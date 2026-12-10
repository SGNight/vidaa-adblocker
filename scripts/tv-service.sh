#!/bin/sh
# Start the vidaa-adblocker filter on the TV.
#
# This is the rc.local entry, as a file of its own:
#
#   if [ -x /var/local/vidaa-adblocker-service.sh ]; then
#       /var/local/vidaa-adblocker-service.sh &
#   fi
#
# It is idempotent: the filter is started only when no live one holds the
# pidfile, so the boot entry and a supervisor can both call it without
# ever running two resolvers on port 53.
#
# The resolver's pidfile is written only after it has bound, so a filter
# that failed to start leaves no pid behind - and the check below would
# not be fooled by one.
umask 022
BASE=/var/local
DIR=$BASE/vidaa-adblocker
BIN=$DIR/vidaa-adblocker
PIDFILE=$DIR/vidaa-adblocker.pid
LOG=$DIR/vidaa-adblocker.log
export PATH=$BASE/bin:$PATH

# no filter, no binary, nothing to do
[ -x $BIN ] || exit 0

# Is a live filter already running?  Same rule as the daemon's: the
# pidfile names a pid, the cmdline says whether that pid is the filter.
# The pidfile is read once - a test and a read would be two moments, and
# the file can vanish between them.
# The cmdline has to START with the binary's path: a loose "does it
# mention vidaa-adblocker" match also matches this very script
# (/bin/sh /var/local/vidaa-adblocker-service.sh), so a pid that the
# kernel handed to one of these shells after a reboot would look like a
# live filter - and the resolver would never come up.
DPID=$(cat $PIDFILE 2>/dev/null)
if [ -n "$DPID" ] && [ -d "/proc/$DPID" ]; then
  CL=$(cat "/proc/$DPID/cmdline" 2>/dev/null)
  case "$CL" in
    "$BIN"*) exit 0 ;;
  esac
fi

# The pidfile is NOT deleted before the launch.  The filter writes it
# only after it has bound port 53, and it overwrites whatever was there,
# so a stale pidfile is harmless: the check above ignores a pid that is
# not a live filter.  Deleting it first would open a window in which two
# filters race for the port - and the loser would leave no pid behind,
# so the supervisor would start another one every cycle.
"$BIN" --listen 127.0.0.1 --port 53 --blocklist $DIR/blocklist.txt \
  --pidfile $PIDFILE >> $LOG 2>&1 &
