// spam_mock_api.go - mock decision-model API for testing the cmaild spam
// filter hook (step-3 of the Laya integration plan).
//
// Usage: go run spam_mock_api.go -addr 127.0.0.1:18081 -mode <mode>
//   modes:
//     spam   → decision "spam",  score 0.97 (delivery → Junk mailbox)
//     junk   → decision "junk",  score 0.70
//     clean  → decision "clean", score 0.05
//     delay  → sleep -delay, then spam  (tests the API timeout → fail open)
//     garbage→ content is not JSON  (tests parse tolerance → fail open)
//     error  → HTTP 500 with an error body
//     chunk  → spam decision answered with Transfer-Encoding: chunked and
//              forced flushes, like real cloud APIs (DeepSeek) even under
//              Connection: close  (tests the de-chunk path)
//
// Both wire protocols cmail speaks are served, told apart by the path:
//
//   /v1/chat/completions   OpenAI-compatible: every mode above answers
//                          with an OpenAI-style body whose content is the
//                          flat decision contract {"decision":..., "score":...}
//   /v1/systemone          Jev-compatible: the mail arrives as a structured
//                          `state`, the task as typed `questions`, and the
//                          answer is a probability per question. Modes:
//     spam   → P(spam) 0.97, P(own notice) 0.02 → spam (0.97)
//     junk   → P(spam) 0.80, P(own notice) 0.05 → junk (0.80)
//     clean  → P(spam) 0.05, P(own notice) 0.30 → clean (0.05)
//     own    → P(spam) 1.00, P(own notice) 0.97 → clean (0.03): a bill the
//              spam question mistakes for bulk mail
//     partial→ only the spam question answered (kind missing)
//     noanswers→ 200 with no answer at all
//     nan    → a probability out of range (1e999)
//     reject → HTTP 422, FastAPI-style detail array
//     delay / garbage / error as above
//
//   flags:
//     -key <bearer>     requests must carry "Authorization: Bearer <key>",
//                       or get 401 (as laya and Jev do) — on both endpoints
//     -score <p>        Jev: answer p for the spam question and 0 for "own
//                       notice", whatever the mode — the mail's score is p,
//                       to set it on either side of a filter level
//     -busy <n>         refuse the first <n> Jev requests with -refuse
//     -refuse <status>  503 (default; with "Retry-After: 1", as laya), 529
//                       or 429
//
// Every OpenAI-style request is also logged with what the daemon put into
// the mail text (the "user" message):
//
//	15:04:05 POST /v1/chat/completions
//	content bytes=<n> want=<OK | MISSING:item> banned=<OK | FOUND:item>
//
// Every Jev-style one with the state it received and the questions it was
// asked:
//
//	15:04:05 POST /v1/systemone
//	state bytes=<n> model=<model | -> questions=<names> want=<...> banned=<...>
//
// -want / -notwant take comma-separated strings that must occur in that
// text (the whole request body, for Jev) / must not occur in it (encoded
// bodies, attachment bytes, markup). -wantfile / -notwantfile read them
// from a file instead, one a line — for strings that contain commas.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// every comma-separated item of list must occur in mail (mustOccur), or
// must not (otherwise); "OK", or the first item that breaks the rule
func audit(list, mail string, mustNot bool) string {
	for _, s := range strings.Split(list, ",") {
		if s == "" {
			continue
		}
		if strings.Contains(mail, s) == mustNot {
			if mustNot {
				return "FOUND:" + s
			}
			return "MISSING:" + s
		}
	}
	return "OK"
}

// the lines of a file, one wanted or banned string a line
func lines(path string) string {
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var keep []string
	for _, s := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if s = strings.TrimSpace(s); s != "" {
			keep = append(keep, s)
		}
	}
	return strings.Join(keep, "\x00")
}

// the comma-separated list (-want) and the file lines (-wantfile), each
// item audited as audit() does one
func auditAll(list, file, mail string, mustNot bool) string {
	if r := audit(list, mail, mustNot); r != "OK" {
		return r
	}
	for _, s := range strings.Split(file, "\x00") {
		if s == "" {
			continue
		}
		if strings.Contains(mail, s) == mustNot {
			if mustNot {
				return "FOUND:" + s
			}
			return "MISSING:" + s
		}
	}
	return "OK"
}

func main() {
	addr := flag.String("addr", "127.0.0.1:18081", "listen address")
	mode := flag.String("mode", "spam", "spam|junk|clean|delay|garbage|error|chunk|own|partial|noanswers|nan|reject")
	delay := flag.Duration("delay", 6*time.Second, "mode delay: how long to sleep before answering")
	want := flag.String("want", "", "comma-separated strings that must occur in the mail text")
	notWant := flag.String("notwant", "", "comma-separated strings that must NOT occur in it")
	wantFile := flag.String("wantfile", "", "file: one string a line that must occur in it")
	notWantFile := flag.String("notwantfile", "", "file: one string a line that must NOT occur in it")
	key := flag.String("key", "", "bearer key requests must carry")
	answer := flag.Float64("score", 0, "Jev: the probability answered for the spam question (own notice 0)")
	busy := flag.Int("busy", 0, "refuse the first n Jev requests with -refuse")
	refuse := flag.Int("refuse", http.StatusServiceUnavailable, "status the -busy refusals answer with")
	flag.Parse()

	decision, score := "clean", 0.05
	switch *mode {
	case "spam", "delay", "chunk":
		decision, score = "spam", 0.97
	case "junk":
		decision, score = "junk", 0.70
	}
	content := fmt.Sprintf(`{"decision": %q, "score": %.2f}`, decision, score)
	if *mode == "garbage" {
		content = "not json at all — 你好世界"
	}

	var mu sync.Mutex
	busyLeft := *busy

	jev := func(w http.ResponseWriter, r *http.Request, raw string) {
		var req struct {
			Model     *string         `json:"model"`
			State     json.RawMessage `json:"state"`
			Questions map[string]struct {
				Type         string            `json:"type"`
				Instructions string            `json:"instructions"`
				Criteria     map[string]string `json:"criteria"`
			} `json:"questions"`
		}
		_ = json.Unmarshal([]byte(raw), &req)
		state := "{}"
		if len(req.State) > 0 {
			state = string(req.State)
		}
		names := make([]string, 0, len(req.Questions))
		for k := range req.Questions {
			names = append(names, k)
		}
		sort.Strings(names)
		model := "-"
		if req.Model != nil {
			model = *req.Model
		}
		fmt.Printf("%s %s %s\n", time.Now().Format("15:04:05"), r.Method, r.URL.Path)
		fmt.Printf("state bytes=%d model=%s questions=%s want=%s banned=%s\n", len(state), model,
			strings.Join(names, ","), auditAll(*want, lines(*wantFile), raw, false),
			auditAll(*notWant, lines(*notWantFile), raw, true))
		if *key != "" && r.Header.Get("Authorization") != "Bearer "+*key {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintln(w, `{"detail":"invalid or missing bearer token"}`)
			return
		}
		mu.Lock()
		refused := busyLeft > 0
		if refused {
			busyLeft--
		}
		mu.Unlock()
		if refused {
			if *refuse == http.StatusServiceUnavailable {
				w.Header().Set("Retry-After", "1")
			}
			w.WriteHeader(*refuse)
			fmt.Fprintf(w, `{"detail":"mock refuses: %s"}`+"\n", http.StatusText(*refuse))
			return
		}
		if *mode == "delay" {
			time.Sleep(*delay)
		}
		w.Header().Set("Content-Type", "application/json")
		switch *mode {
		case "error":
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintln(w, `{"detail": "mock internal error"}`)
		case "reject":
			w.WriteHeader(http.StatusUnprocessableEntity)
			fmt.Fprintln(w, `{"detail": [{"loc": ["body", "questions"], "msg": "field required", "type": "value_error"}]}`)
		case "garbage":
			fmt.Fprintln(w, content)
		case "noanswers":
			fmt.Fprintln(w, `{"model": "mock", "answers": {}, "usage": {"input_tokens": 100, "output_tokens": 0}}`)
		case "nan":
			fmt.Fprintln(w, `{"model": "mock", "answers": {"is_spam": {"type": "noul", "noul": 1e999}}, "usage": {"input_tokens": 100, "output_tokens": 0}}`)
		case "partial":
			fmt.Fprintln(w, `{"model": "mock", "answers": {"is_spam": {"type": "noul", "noul": 0.97}}, "usage": {"input_tokens": 100, "output_tokens": 0}}`)
		default:
			noul, own := 0.05, 0.30
			switch *mode {
			case "spam", "delay":
				noul, own = 0.97, 0.02
			case "junk":
				noul, own = 0.80, 0.05
			case "own":
				noul, own = 1.00, 0.97
			}
			if *answer > 0 {
				noul, own = *answer, 0
			}
			rest := 1 - own
			fmt.Fprintf(w, `{"model": "mock", "answers": {"is_spam": {"type": "noul", "noul": %.2f},`+
				`"kind": {"type": "choice", "choice": "conversation", "confidence": 0.5, "probabilities": `+
				`{"conversation": %.4f, "own_notice": %.2f, "promotion": %.4f, "fraud": %.4f}}},`+
				`"usage": {"input_tokens": 120, "output_tokens": 0}}`+"\n",
				noul, rest*0.3, own, rest*0.3, rest*0.4)
		}
	}

	handler := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if strings.HasSuffix(r.URL.Path, "/systemone") {
			jev(w, r, string(body))
			return
		}
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &req)
		mail := ""
		for _, m := range req.Messages {
			if m.Role == "user" {
				mail = m.Content
			}
		}
		fmt.Printf("%s %s %s\n", time.Now().Format("15:04:05"), r.Method, r.URL.Path)
		fmt.Printf("content bytes=%d want=%s banned=%s\n", len(mail),
			auditAll(*want, lines(*wantFile), mail, false), auditAll(*notWant, lines(*notWantFile), mail, true))
		if *key != "" && r.Header.Get("Authorization") != "Bearer "+*key {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintln(w, `{"error": {"message": "invalid or missing bearer token"}}`)
			return
		}
		if *mode == "error" {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintln(w, `{"error": {"message": "mock internal error"}}`)
			return
		}
		if *mode == "delay" {
			time.Sleep(*delay)
		}
		w.Header().Set("Content-Type", "application/json")
		if *mode == "chunk" {
			// hide Content-Length (forces Go into chunked encoding) and
			// flush in pieces so several real chunks go out
			w.Header().Del("Content-Length")
			body := fmt.Sprintf(`{"choices": [{"message": {"role": "assistant", `+
				`"content": %q}}]}`, content)
			fl, _ := w.(http.Flusher)
			for _, part := range []string{body[:20], body[20:60], body[60:]} {
				fmt.Fprint(w, part)
				if fl != nil {
					fl.Flush()
				}
			}
			return
		}
		fmt.Fprintf(w, `{"choices": [{"message": {"role": "assistant", `+
			`"content": %q}}]}`, content)
	}
	fmt.Printf("mock API (%s) listening on http://%s\n", *mode, *addr)
	http.ListenAndServe(*addr, http.HandlerFunc(handler))
}
