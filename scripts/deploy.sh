#!/usr/bin/env bash
# deploy.sh - one-shot deploy of rustmail to rj103 (or $HOST): sync the
# sources, build, install the systemd *user* services, start them and run
# the test suites.
# usage: scripts/deploy.sh [user@host] [workdir]
set -euo pipefail

HOST="${1:-rj103}"
DIR="${2:-rustmail}"

echo "==> uploading sources to $HOST:~/$DIR"
tar czf - Cargo.toml config.json src systemd scripts tests README.md |
    ssh "$HOST" "mkdir -p ~/$DIR && tar xzf - -C ~/$DIR"

echo "==> building (release; needs ~/.cargo/bin on the host)"
ssh "$HOST" "export PATH=\$HOME/.cargo/bin:\$PATH; cd ~/$DIR && cargo build --release"

echo "==> installing the binaries at the deployment root"
ssh "$HOST" "cd ~/$DIR && cp -f target/release/rustmaild target/release/rustmailctl \
                    target/release/rustmailweb target/release/spamtext_harness ."

echo "==> granting CAP_NET_BIND_SERVICE (rebuilds drop file capabilities)"
ssh "$HOST" "cd ~/$DIR && bash scripts/grant_bind.sh"

echo "==> selftest"
ssh "$HOST" "cd ~/$DIR && ./rustmailctl selftest"

echo "==> creating users alice/bob (errors OK if they exist)"
ssh "$HOST" "cd ~/$DIR && ./rustmailctl -c config.json adduser alice alicepw1 2>/dev/null || true
             cd ~/$DIR && ./rustmailctl -c config.json adduser bob bobpw2222 2>/dev/null || true"

echo "==> stopping the legacy C cmail services if they hold the ports"
ssh "$HOST" 'export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
             systemctl --user stop cmail-web cmail 2>/dev/null || true
             pkill -x rustmaild 2>/dev/null; sleep 0.5; true'

echo "==> generating self-signed TLS certificate (if missing)"
ssh "$HOST" "cd ~/$DIR && ./rustmailctl gencert certs \"\$(hostname)\""

echo "==> generating the DKIM signing key (if missing; the web UI's DNS"
echo "    guide shows its TXT record, so the suites expect it to exist)"
ssh "$HOST" "cd ~/$DIR && ./rustmailctl -c config.json dkim || true"

echo "==> one-time migration (review M-1/M-2): the independent web"
echo "    session secret via webadmin — it also regenerates the admin"
echo "    credentials (printed once) — and the modes of the existing"
echo "    secret files"
WU=$(ssh "$HOST" "cd ~/$DIR && sed -n 's/.*\"web_admin_user\": \"\([^\"]*\)\".*/\1/p' config.json | head -1")
ssh "$HOST" "cd ~/$DIR && grep -q '\"web_session_secret\": \"[0-9a-f]\"' config.json || ./rustmailctl -c config.json webadmin ${WU:+$WU}"
ssh "$HOST" "cd ~/$DIR && chmod 600 config.json data/users.txt certs/server.key certs/*.bak-* 2>/dev/null; stat -c '%a %n' config.json data/users.txt certs/server.key 2>/dev/null"

echo "==> installing systemd user units"
ssh "$HOST" 'mkdir -p ~/.config/systemd/user
             cp ~/'"$DIR"'/systemd/rustmail.service ~/.config/systemd/user/
             cp ~/'"$DIR"'/systemd/rustmail-web.service ~/.config/systemd/user/'

echo "==> starting rustmail.service (systemctl --user)"
ssh "$HOST" 'export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
             systemctl --user daemon-reload
             systemctl --user enable rustmail.service >/dev/null
             systemctl --user restart rustmail.service
             echo "rustmail.service: $(systemctl --user is-active rustmail.service)"'

echo "==> listening sockets (TLS 465/995/993; plaintext disabled)"
ssh "$HOST" "ss -tln | grep -E '465|995|993' || true"

echo "==> best-effort: enable lingering so services survive logout"
ssh "$HOST" 'loginctl enable-linger 2>/dev/null || echo "(skipped: needs sudo/polkit)"'

echo "==> running test suite (over implicit TLS)"
ssh "$HOST" "cd ~/$DIR && rm -rf data/users/alice data/users/bob 2>/dev/null || true
             python3 tests/test_suite.py 127.0.0.1 465 995 993 tls"

echo "==> running stdlib client cross-validation (implicit TLS)"
ssh "$HOST" "cd ~/$DIR && python3 tests/stdlib_clients.py 127.0.0.1 465 995 993 tls"

echo "==> running TLS tests (implicit ports; plaintext expected closed)"
ssh "$HOST" "cd ~/$DIR && python3 tests/test_tls.py 127.0.0.1 465 995 993 0 0 0"

echo "==> installing web UI service"
ssh "$HOST" 'export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
             systemctl --user daemon-reload
             systemctl --user enable rustmail-web.service >/dev/null
             systemctl --user restart rustmail-web.service
             echo "rustmail-web.service: $(systemctl --user is-active rustmail-web.service)"'

echo "==> running web UI functional tests (HTTPS UI + POP3 via TLS 995)"
ssh "$HOST" "cd ~/$DIR && python3 tests/test_webui.py 127.0.0.1:8090 995 tls tls"

echo "==> running the hardening / greylist / quota / dkim / relay suites"
ssh "$HOST" "cd ~/$DIR && python3 tests/test_hardening.py ~/$DIR"
ssh "$HOST" "cd ~/$DIR && python3 tests/test_greylist.py ~/$DIR"
ssh "$HOST" "cd ~/$DIR && python3 tests/test_quota.py ~/$DIR"
ssh "$HOST" "cd ~/$DIR && python3 tests/test_quota_suffix.py ~/$DIR"
ssh "$HOST" "cd ~/$DIR && python3 tests/test_dkim_verify.py ~/$DIR"
ssh "$HOST" "cd ~/$DIR && python3 tests/test_relay_regress.py ~/$DIR"

echo "==> running the spam-text extraction suite (cargo harness)"
ssh "$HOST" "export PATH=\$HOME/.cargo/bin:\$PATH; cd ~/$DIR && python3 tests/test_spamtext.py"

echo "==> running the config-UI / tabs suites"
ssh "$HOST" "cd ~/$DIR && python3 tests/verify_tabs.py"
ssh "$HOST" "cd ~/$DIR && bash tests/verify_config_ui.sh"

echo "==> running the R-5 web-save regression (own scratch instance on 18090"
echo "    — verify_config_ui.sh tears its instance down at exit)"
ssh "$HOST" "cd ~/$DIR && bash tests/r5_run.sh \$HOME/$DIR"

ssh "$HOST" "cd ~/$DIR && bash tests/verify_pop3_off.sh"

echo "==> running the decision-model end-to-end suite (mock API)"
ssh "$HOST" "export PATH=\$HOME/.cargo/bin:\$PATH:\$HOME/toolchain/go1.22.5/bin; cd ~/$DIR && bash tests/test_spam_filter.sh" ||
    echo "(spam_filter suite needs docker/go on port 80 — see its output above)"

echo "==> running the stress suite (tests/stress_run.sh builds the isolated"
echo "    newdomain.test instance; 30s of polls instead of the default 120)"
ssh "$HOST" "cd ~/$DIR && bash tests/stress_run.sh \$HOME/$DIR 30"

echo "==> final state: config still TLS-only, plaintext still refused"
ssh "$HOST" "cd ~/$DIR && python3 tests/test_tls.py 127.0.0.1 465 995 993 0 0 0 2>&1 | grep -E 'refused|passed'"

echo "==> done. manage the services with:"
echo "    ssh $HOST 'systemctl --user start|stop|restart|status rustmail rustmail-web'"
echo "    web UI: https://$HOST:8090/  (ssh $HOST 'journalctl --user -u rustmail -f')"
echo "    mail clients: SMTPS 465 / POP3S 995 / IMAPS 993 (TLS only)"