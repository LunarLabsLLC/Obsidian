set -euo pipefail

server=${1:?Pass the disposable HTTPS fixture origin}
container=${2:?Pass the disposable fixture server container name}
[[ $server =~ ^https://127\.0\.0\.1:[1-9][0-9]{0,4}$ ]]

state=$(mktemp -d "${TMPDIR:-/tmp}/obsidian-maintenance.XXXXXXXX")
control_id=${state##*.}
mailbox="cache/obsidian-maintenance-$control_id"
control_pid=
maintenance() {
    timeout 15s docker exec "$container" /fixture/obsidian-server maintenance "$@"
}
cleanup() {
    status=$?
    trap - EXIT
    touch "$state/stop"
    if [ -n "$control_pid" ]; then
        wait "$control_pid" || status=1
    fi
    maintenance off || status=1
    rm -r -- "$state"
    exit "$status"
}
trap cleanup EXIT

maintenance off
adb install -r app-debug.apk
adb install -r app-debug-androidTest.apk

(
    for action in on off; do
        while ! adb shell run-as gg.scala.obsidian ls "$mailbox/$action.request" >/dev/null 2>&1; do
            if [ -e "$state/stop" ]; then exit 0; fi
            sleep 0.25
        done
        if [ "$action" = on ]; then
            maintenance on --message 'Synthetic maintenance acceptance'
        else
            maintenance off
        fi
        adb shell run-as gg.scala.obsidian touch "$mailbox/$action.done"
    done
) &
control_pid=$!

test_method=verifiedPullAndExplicitRetryAgainstLiveServer
timeout 180s adb shell am instrument -w -r \
    -e obsidianTestServer "$server" -e obsidianMaintenanceControl "$control_id" \
    -e class "gg.scala.obsidian.android.vault.LiveMaintenanceTest#$test_method" \
    gg.scala.obsidian.test/androidx.test.runner.AndroidJUnitRunner \
    | tr -d '\r' | tee maintenance-instrumentation.log
grep -Fx "INSTRUMENTATION_STATUS: test=$test_method" maintenance-instrumentation.log
grep -Fx 'INSTRUMENTATION_STATUS_CODE: 0' maintenance-instrumentation.log
grep -Fx 'OK (1 test)' maintenance-instrumentation.log
