#!/bin/ksh
# One reviewed stage dispatcher for the signed OSMAP service-stability build.
# It never installs, activates or stops a service.
set -eu
umask 077
PATH=/usr/local/bin:/usr/bin:/bin
export PATH

case "${1:-}" in
--check-only|--prepare-stage) mode="$1" ;;
*) print -u2 -- 'stage_dispatch code=mode_refused'; exit 2 ;;
esac

source_commit=509eb7ae28b107dfbe6d6b2e49e184bc7f8c4525
source_tree_sha256=28cfbe8f64e215acb490986a6ecbdaf0657bfb194aed8895825d8071ab05a345
binary_sha256=72c14c63a549374b22993e4b119f1f1601cb2a65c10b978aa7661b12477486f1
rc_sha256=8c3afb7e82a9a1d8a0106ecfef998eba36a11d1c014f132e6fd9eee615530d32
old_binary_sha256=d393f777d81c4061ec0e0d566199123fd68bb1fa09c94f970ac64f3baabb742e
native_receipt_sha256=2520f9cb8b80619ba7b128f6167bfade4a5846e9676d24bc163216b60923bcb1
build_receipt_sha256=68c421ab56167524e42725e2693b02c47840661996d93a1ba20b02d62d9c8527
qualification_sha256=9c7b7f058ad117862ea5f8a106745264a43e3111beb7abc4ddeea86d1e581416
signer=F55E404E91A0753701F91B01A7228D3FB5084B34
public_key_sha256=17bf665c1d448ab687d8ab4eaf2e0ef966453d72e59bebccf50a514a513b388f

case "$(/bin/hostname)" in
obsd1.blackbagsecurity.com)
    old_rc_sha256=437c333c019fa18620d5a8a5a03bd3054ec035beba92547d672dc257873a81c7 ;;
mail.blackbagsecurity.com)
    old_rc_sha256="$rc_sha256" ;;
*) print -u2 -- 'stage_dispatch code=host_refused'; exit 1 ;;
esac

source_root="$HOME/OSMAP-stability-509eb7a"
artifact_root="$HOME/.osmap-service-stability-509eb7a"
script_dir="$(cd "$(/usr/bin/dirname "$0")" && pwd -P)"
delivery_root="$(cd "$script_dir/../.." && pwd -P)"
fail() { print -u2 -- "stage_dispatch code=$1"; exit 1; }

[ -d "$artifact_root" ] && [ ! -L "$artifact_root" ] || fail artifact_root_refused
[ "$(/usr/bin/stat -f '%Su:%Sg:%Lp' "$artifact_root")" = 'foo:foo:700' ] || fail artifact_root_custody_refused
[ "$(/usr/bin/stat -f '%Su:%Sg:%Lp:%l' "$artifact_root/shopkeeper-public.asc")" = 'foo:foo:600:1' ] || fail public_key_custody_refused
[ "$(/bin/sha256 -q "$artifact_root/shopkeeper-public.asc")" = "$public_key_sha256" ] || fail public_key_refused
[ "$(/usr/local/bin/gpg --batch --with-colons --show-keys "$artifact_root/shopkeeper-public.asc" 2>/dev/null | /usr/bin/awk -F: '$1=="fpr"{print $10;exit}')" = "$signer" ] || fail public_key_fingerprint_refused
GNUPGHOME="$artifact_root/gpg"
export GNUPGHOME
if [ ! -e "$GNUPGHOME" ] && [ ! -L "$GNUPGHOME" ]; then
    /usr/bin/install -d -m 0700 "$GNUPGHOME" || fail gpg_home_create_refused
fi
[ -d "$GNUPGHOME" ] && [ ! -L "$GNUPGHOME" ] &&
    [ "$(/usr/bin/stat -f '%Su:%Sg:%Lp' "$GNUPGHOME")" = 'foo:foo:700' ] || fail gpg_home_custody_refused
/usr/local/bin/gpg --batch --quiet --import "$artifact_root/shopkeeper-public.asc" >/dev/null 2>&1 || fail public_key_import_refused

cd "$delivery_root"
/usr/local/bin/git ls-files --error-unmatch -- \
    maint/account-runtime/stage_service_stability_20261202.ksh \
    maint/account-runtime/install_account_password.py >/dev/null 2>&1 || fail delivery_source_untracked
/usr/local/bin/git verify-commit HEAD >/dev/null 2>&1 || fail delivery_signature_refused
[ "$(/usr/local/bin/git show -s --format=%GF HEAD)" = "$signer" ] || fail delivery_signer_refused
/usr/local/bin/git diff --quiet HEAD -- || fail delivery_tree_changed

cd "$source_root"
[ "$(/usr/local/bin/git rev-parse HEAD)" = "$source_commit" ] || fail source_commit_refused
/usr/local/bin/git verify-commit HEAD >/dev/null 2>&1 || fail source_signature_refused
[ "$(/usr/local/bin/git show -s --format=%GF HEAD)" = "$signer" ] || fail source_signer_refused
/usr/local/bin/git diff --quiet HEAD -- || fail source_tree_changed
[ "$(/usr/local/bin/git ls-tree -r --full-tree HEAD | /bin/sha256 -q)" = "$source_tree_sha256" ] || fail source_manifest_refused

[ "$(/bin/sha256 -q "$artifact_root/native.receipt")" = "$native_receipt_sha256" ] || fail native_receipt_refused
[ "$(/bin/sha256 -q "$artifact_root/build.receipt")" = "$build_receipt_sha256" ] || fail build_receipt_refused
[ "$(/bin/sha256 -q "$artifact_root/qualification.json")" = "$qualification_sha256" ] || fail qualification_refused
[ "$(/bin/sha256 -q "$artifact_root/account-passwd")" = "$binary_sha256" ] || fail binary_refused
[ "$(/bin/sha256 -q "$source_root/maint/account-runtime/rc.d/osmap_account_password")" = "$rc_sha256" ] || fail rc_refused
[ "$(/usr/bin/doas -n /bin/sha256 -q /usr/local/libexec/osmap/account-passwd)" = "$old_binary_sha256" ] || fail old_binary_changed
[ "$(/usr/bin/doas -n /bin/sha256 -q /etc/rc.d/osmap_account_password)" = "$old_rc_sha256" ] || fail old_rc_changed

print -- "stage_dispatch result=PRECHECK_PASS host=$(/bin/hostname) source=$source_commit"
[ "$mode" = '--prepare-stage' ] || exit 0

/usr/bin/doas -n /usr/local/bin/python3 "$script_dir/install_account_password.py" \
    --prepare-stage --source-commit "$source_commit" \
    --binary-source "$artifact_root/account-passwd" \
    --rc-source "$source_root/maint/account-runtime/rc.d/osmap_account_password" \
    --binary-sha256 "$binary_sha256" --rc-sha256 "$rc_sha256" \
    --old-binary-sha256 "$old_binary_sha256" --old-rc-sha256 "$old_rc_sha256" \
    --source-manifest-sha256 "$source_tree_sha256" \
    --qualification-report-sha256 "$qualification_sha256"
