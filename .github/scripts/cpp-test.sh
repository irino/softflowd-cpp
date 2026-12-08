#!/bin/sh
# Builds the C version (the reference) and the C++ version (this repository),
# runs the unit tests of the C++ version, and compares the two with
# tools/softflowd_test.py (compat): the exported datagrams, the control replies,
# the logs, the errors of the command line, and, as root, a live capture on lo.
# The C++ version is built with AddressSanitizer and UndefinedBehaviorSanitizer
# (the build type Debug of CMakeLists.txt), so that an error of memory aborts
# the run.
#
# The C version is not part of this repository.  Check out
# https://github.com/irino/softflowd into $SOFTFLOWD_C_DIR (default:
# softflowd-c, a directory of this repository) before running this script.  The
# test programs are those of softflowd-tools, which CI checks out as tools/
# (https://github.com/irino/softflowd-tools; clone it there by hand).  They
# default to the paths of the layout of softflowd (./softflowd, cpp/build/, ...), so every
# binary is named on the command line here.
#
# usage: cpp-test.sh [ntopng]
#   ntopng: build the C++ version with -DSOFTFLOWD_CPP_NTOPNG=ON (it needs libzmq)
#           and compare the ntopng messages of the two versions as well.
set -eu

NTOPNG=off
[ "${1:-}" = ntopng ] && NTOPNG=on

C_DIR=${SOFTFLOWD_C_DIR:-softflowd-c}
BUILD=build

[ -f tools/softflowd_test.py ] || {
    echo "tools/ is missing: clone https://github.com/irino/softflowd-tools.git as tools/" >&2
    exit 1
}
[ -f "$C_DIR/configure.ac" ] || {
    echo "the C version is not in $C_DIR: check out https://github.com/irino/softflowd there" >&2
    exit 1
}

SUDO=
[ "$(id -u)" -ne 0 ] && SUDO="sudo -E"

# The C version, the reference.  With ntopng it has the ntopng support too, as
# the usage of the C++ version tells of it and the texts are compared.
(
    cd "$C_DIR"
    autoreconf -if
    if [ "$NTOPNG" = on ]; then
        ./configure --enable-ntopng
    else
        ./configure
    fi
    make -j"$(nproc)"
)

# The C++ version.
if [ "$NTOPNG" = on ]; then
    cmake -S . -B "$BUILD" -DCMAKE_BUILD_TYPE=Debug -DSOFTFLOWD_CPP_NTOPNG=ON
else
    cmake -S . -B "$BUILD" -DCMAKE_BUILD_TYPE=Debug
fi
cmake --build "$BUILD" -j"$(nproc)"
ctest --test-dir "$BUILD" --output-on-failure

# Sample captures, so that the job does not depend on downloading them.
mkdir -p pcaps
python3 tools/gen_ci_smoke_pcap.py -n 20 pcaps/http.cap
python3 tools/gen_ci_smoke_pcap.py -6 -n 20 pcaps/v6-http.cap

# The daemon check needs /var/empty (the chroot of a daemon); it is skipped
# where /dev/log exists, as it is on a runner with journald.
$SUDO mkdir -p /var/empty

# softflowd vs softflowd+.  Root, for the live capture on lo.
$SUDO env "PATH=$PATH" python3 tools/softflowd_test.py \
    --a "$C_DIR/softflowd" --b "./$BUILD/softflowd+" \
    --ctl-a "$C_DIR/softflowctl" --ctl-b "./$BUILD/softflowctl+" \
    --strict --psamp --pcap-dir pcaps --no-benchmark --no-gauge-clock --no-cache

# The record layout of an IPv6 packet with the protocol 1 (an unusual flow).
python3 tools/ipfix_regress.py "./$BUILD/softflowd+"

if [ "$NTOPNG" = on ]; then
    # The C version built above has the ntopng support (it needs libzmq); its
    # messages are compared with those of the C++ version built above.
    $SUDO env "PATH=$PATH" python3 tools/softflowd_test.py \
        --a "$C_DIR/softflowd" --b "./$BUILD/softflowd+" \
        --ctl-a "$C_DIR/softflowctl" --ctl-b "./$BUILD/softflowctl+" \
        --skip-parity --skip-psamp --skip-ctl --ntopng \
        --ntopng-bin "$C_DIR/softflowd" --ntopng-cpp-bin "./$BUILD/softflowd+" \
        --pcap-dir pcaps --no-benchmark --no-gauge-clock --no-cache
fi
