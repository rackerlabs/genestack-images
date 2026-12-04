#!/usr/bin/env bash
# Stop Gnocchi from restoring ended resources when inactivity detection is
# disabled.
#
# Gnocchi 4.7+ clears a resource's ended_at timestamp when metricd processes a
# measure stamped at or after it. Ceilometer polling and notifications are
# asynchronous, so samples stamped shortly after a deletion restore resources
# that were explicitly ended. This carries the runtime change from upstream
# gnocchixyz/gnocchi#1532 (issue #1527): restore only when
# [metricd] metric_inactive_after > 0, the only case where Gnocchi ends
# resources itself.
#
# The patch is branch-specific. GNOCCHI_VERSION is the Gnocchi source ref the
# image is built from; the stable/4.8 workflow leg builds from master. Every
# other ref is skipped explicitly so the change is never silently carried to a
# branch it was not generated against. See PATCHES.md.
set -euo pipefail

case "${GNOCCHI_VERSION:-master}" in
    master)
        patch_file=/opt/no-restore-without-inactivity-detection-master.patch
        ;;
    stable/4.7)
        patch_file=/opt/no-restore-without-inactivity-detection-stable-4.7.patch
        ;;
    *)
        echo "No Gnocchi resource restore patch for ${GNOCCHI_VERSION:-master}; skipping."
        exit 0
        ;;
esac

# gnocchi.__file__ is .../site-packages/gnocchi/__init__.py, so the root that
# contains the top-level "gnocchi" package is two parents up.
gnocchi_root="$('/var/lib/openstack/bin/python' -c \
    'import pathlib, gnocchi; print(pathlib.Path(gnocchi.__file__).resolve().parent.parent)')"
storage_py="${gnocchi_root}/gnocchi/storage/__init__.py"
marker='if resource.ended_at is not None and indexer_driver.conf.metricd.metric_inactive_after > 0:'

if [ ! -f "${storage_py}" ]; then
    echo "ERROR: expected ${storage_py} but it was not found." >&2
    exit 1
fi

if grep -qF "${marker}" "${storage_py}"; then
    echo "Gnocchi resource restore check already requires inactivity detection; skipping."
    exit 0
fi

echo "Applying Gnocchi resource restore patch for ${GNOCCHI_VERSION:-master}."
patch --batch --forward --fuzz=0 --directory="${gnocchi_root}" --strip=1 \
    < "${patch_file}"

grep -qF "${marker}" "${storage_py}"

"/var/lib/openstack/bin/python" -m py_compile "${storage_py}"

echo "Gnocchi resource restore patch complete."
