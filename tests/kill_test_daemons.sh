#!/usr/bin/env bash
# kill_test_daemons.sh - kill every rustmaild/rustmailweb instance EXCEPT the
# production ones. The production daemon forks a child per connection and
# the children carry its command line, so a process is production when its
# command line is that of a unit's main process - the daemon itself and
# every connection it is serving - or names the production config or root
# directory. Sparing the main pid alone, as some suites did, killed
# whatever production session happened to be open when the suite started.
# /proc/<pid>/cwd is unreadable on this host (hidepid), so cwd-based
# identification does not work — cmdline matching is the reliable way.
#
# KILL_TEST_DRYRUN=1 only says what it would do: nothing is killed and the
# test ports are left alone.
set -u
DRYRUN=${KILL_TEST_DRYRUN:-0}

cmdline() { tr '\0' ' ' < /proc/"$1"/cmdline 2>/dev/null; }
# the command line of a unit's main process, empty when it does not run
main_cmd() { local pid; pid=$(systemctl --user show "$1" -p MainPID --value 2>/dev/null)
             [ -n "$pid" ] && cmdline "$pid" || true; }

DAEMON=$(main_cmd rustmail)
CONSOLE=$(main_cmd rustmail-web)
for p in $(pgrep -x rustmaild) $(pgrep -x rustmailweb); do
    c=$(cmdline "$p")
    [ -n "$c" ] || continue          # cannot tell what it is: leave it alone
    case "$c" in
        "$DAEMON"|"$CONSOLE"|*"$HOME/rustmail/config.json"*|*"rustmailweb -root $HOME/rustmail"*)
            [ "$DRYRUN" = 1 ] && echo "production, kept $p ($c)"
            ;;
        *)
            if [ "$DRYRUN" = 1 ]; then
                echo "would kill $p ($c)"
            else
                kill "$p" 2>/dev/null && echo "killed test instance $p ($c)"
            fi
            ;;
    esac
done
[ "$DRYRUN" = 1 ] && exit 0
sleep 0.5
# backstop: free the standard test ports if anything is still bound
fuser -k 1465/tcp 1995/tcp 1993/tcp 18090/tcp 18091/tcp 2>/dev/null
exit 0
