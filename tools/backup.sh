#!/usr/bin/env sh
# 备份数据库与全部密钥。需要 sqlite3、openssl。
set -eu
export LC_ALL=C

cd "$(dirname "$0")/.."

DATA_DIR=${DATA_DIR:-data}
BACKUP_DIR=${BACKUP_DIR:-backups}
DB=${DB:-$DATA_DIR/re0auth.db}
CONFIG_SET=${CONFIG:+yes}
CONFIG=${CONFIG:-config.toml}

umask 077

fail() {
    echo "$*" >&2
    exit 1
}

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    return 0
}

is_kid() {
    [ ${#1} -eq 16 ] || return 1
    case "$1" in
        *[!0-9a-f]*) return 1 ;;
    esac
    return 0
}

mode_of() {
    stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null || true
}

require_private() {
    case "$(uname -s)" in
        MINGW*|MSYS*|CYGWIN*) return 0 ;;
    esac
    mode=$(mode_of "$1")
    [ -n "$mode" ] || return 0
    case "$mode" in
        400|500|600|700) return 0 ;;
    esac
    fail "$2 必须私有: $1 (mode $mode)"
}

check_master_key() {
    [ -f "$1" ] || fail "缺少$2: $1"
    [ -r "$1" ] || fail "$2 不可读: $1"
    hex=$(tr -d '\r\n' < "$1")
    [ ${#hex} -eq 64 ] || fail "$2 必须是 64 位 hex: $1"
    case "$hex" in
        *[!0-9a-fA-F]*) fail "$2 含非 hex 字符: $1" ;;
    esac
}

check_private_pem() {
    [ -f "$1" ] || fail "缺少$2: $1"
    [ -s "$1" ] || fail "$2 为空: $1"
    first=$(head -n 1 "$1" | tr -d '\r')
    [ "$first" = "-----BEGIN PRIVATE KEY-----" ] ||
        fail "$2 必须是 PKCS#8 PEM: $1"
}

key_kid() {
    key_tmp=$(mktemp "$BACKUP_DIR/.pub.XXXXXX") || return 1
    if ! openssl rsa -in "$1" -RSAPublicKey_out -outform DER -out "$key_tmp" 2>/dev/null; then
        rm -f "$key_tmp"
        key_tmp=""
        return 1
    fi
    [ -s "$key_tmp" ] || {
        rm -f "$key_tmp"
        key_tmp=""
        return 1
    }
    kid=$(sha256sum "$key_tmp" | cut -c1-16)
    rm -f "$key_tmp"
    key_tmp=""
    [ ${#kid} -eq 16 ] || return 1
    printf '%s\n' "$kid"
}

tmp_dump=""
stage=""
key_tmp=""
cleanup() {
    if [ -n "$key_tmp" ]; then rm -f "$key_tmp"; fi
    if [ -n "$tmp_dump" ]; then rm -f "$tmp_dump"; fi
    if [ -n "$stage" ]; then rm -rf "$stage"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

command -v sqlite3 >/dev/null 2>&1 ||
    fail "缺少 sqlite3 命令；用 .backup 才能拿到一致快照"
command -v openssl >/dev/null 2>&1 ||
    fail "缺少 openssl 命令；无法校验签名密钥 kid"

mkdir -p "$BACKUP_DIR" || fail "无法创建备份目录: $BACKUP_DIR"
tmp_dump=$(mktemp "$BACKUP_DIR/.config.XXXXXX") || fail "无法创建临时文件"

cfg_master=""
cfg_signing=""
cfg_vault=""
cfg_version=""
cfg_retired=""
if [ -f "$CONFIG" ]; then
    awk '
        function trim(s) {
            sub(/^[ \t]+/, "", s)
            sub(/[ \t]+$/, "", s)
            return s
        }
        function unquote(s) {
            s = trim(s)
            if (s !~ /^"/) return ""
            sub(/^"/, "", s)
            sub(/".*$/, "", s)
            return s
        }
        function emit_retired(block,   rest, elem, ver, fil, elems, tmp, files, versions) {
            rest = block
            elems = 0
            while (match(rest, /\{[^}]*\}/)) {
                elems++
                elem = substr(rest, RSTART, RLENGTH)
                ver = ""
                fil = ""
                if (match(elem, /(^|[^A-Za-z0-9_])version[ \t]*=[ \t]*[0-9]+/)) {
                    ver = substr(elem, RSTART, RLENGTH)
                    sub(/^.*version[ \t]*=[ \t]*/, "", ver)
                }
                if (match(elem, /(^|[^A-Za-z0-9_])file[ \t]*=[ \t]*"[^"]*"/)) {
                    fil = substr(elem, RSTART, RLENGTH)
                    sub(/^.*file[ \t]*=[ \t]*"/, "", fil)
                    sub(/"$/, "", fil)
                }
                if (ver == "" || fil == "") {
                    print "bad_retired=1"
                } else {
                    print "retired=" ver ":" fil
                }
                rest = substr(rest, RSTART + RLENGTH)
            }
            tmp = block
            files = gsub(/file[ \t]*=[ \t]*"/, "", tmp)
            tmp = block
            versions = gsub(/version[ \t]*=[ \t]*[0-9]+/, "", tmp)
            if (files != elems || versions != elems) {
                print "bad_retired=1"
            }
        }
        BEGIN { section = ""; collecting = 0; block = "" }
        {
            line = $0
            sub(/\r$/, "", line)
            t = trim(line)
            if (t == "" || t ~ /^#/) next
            if (t ~ /^\[/) {
                section = t
                gsub(/[ \t]/, "", section)
                sub(/\].*$/, "]", section)
                collecting = 0
                if (section != "[crypto]" && section ~ /^\[\[?crypto[.\]]/) {
                    print "unsupported_crypto_table=1"
                }
                next
            }
            if (section != "[crypto]") {
                if (section == "") {
                    eq = index(t, "=")
                    if (eq > 0) {
                        rkey = trim(substr(t, 1, eq - 1))
                        if (rkey == "crypto" || rkey ~ /^crypto[ \t]*\./ ||
                            rkey ~ /^"crypto"[ \t]*\./) {
                            print "unsupported_crypto_key=1"
                        }
                    }
                }
                next
            }
            if (collecting) {
                block = block "\n" t
                if (t ~ /\]/) {
                    collecting = 0
                    emit_retired(block)
                }
                next
            }
            eq = index(t, "=")
            if (eq == 0) next
            key = trim(substr(t, 1, eq - 1))
            val = substr(t, eq + 1)
            if (key ~ /\./) {
                print "unsupported_crypto_key=1"
                next
            }
            if (key == "retired_master_key_files") {
                block = val
                if (val ~ /\]/) emit_retired(block)
                else collecting = 1
                next
            }
            if (key == "master_key_version") {
                sub(/#.*$/, "", val)
                print "master_key_version=" trim(val)
                next
            }
            if (key == "master_key_file" || key == "signing_key_file" ||
                key == "connector_secret_file") {
                print key "=" unquote(val)
                next
            }
            print "unsupported_crypto_key=1"
        }
        END {
            if (collecting) {
                print "error=unterminated_retired" > "/dev/stderr"
                exit 3
            }
        }
    ' "$CONFIG" > "$tmp_dump" || fail "解析配置失败: $CONFIG"

    while IFS= read -r line; do
        [ -n "$line" ] || continue
        key=${line%%=*}
        val=${line#*=}
        case "$key" in
            master_key_file) cfg_master=$val ;;
            signing_key_file) cfg_signing=$val ;;
            connector_secret_file) cfg_vault=$val ;;
            master_key_version) cfg_version=$val ;;
            retired) cfg_retired="${cfg_retired}${val}
" ;;
            bad_retired) fail "旧主密钥条目缺 version/file: $CONFIG" ;;
            unsupported_crypto_table) fail "不支持数组表形式的 crypto 配置: $CONFIG" ;;
            unsupported_crypto_key) fail "不支持 dotted-key crypto 配置: $CONFIG" ;;
            *) fail "配置解析异常: $key" ;;
        esac
    done < "$tmp_dump"
elif [ -n "$CONFIG_SET" ]; then
    fail "配置不存在: $CONFIG"
fi

[ -z "${RE0AUTH_ENCRYPTION_KEY:-}" ] ||
    fail "RE0AUTH_ENCRYPTION_KEY 无法安全备份；改用 master_key_file"

if [ -n "${MASTER_KEY_FILE:-}" ]; then
    master_file=$MASTER_KEY_FILE
elif [ -n "${RE0AUTH_CRYPTO__MASTER_KEY_FILE:-}" ]; then
    master_file=$RE0AUTH_CRYPTO__MASTER_KEY_FILE
elif [ -n "${KEY_DIR:-}" ]; then
    master_file=$KEY_DIR/master.key
else
    master_file=$cfg_master
fi

if [ -n "${SIGNING_KEY_FILE:-}" ]; then
    signing_file=$SIGNING_KEY_FILE
elif [ -n "${RE0AUTH_CRYPTO__SIGNING_KEY_FILE:-}" ]; then
    signing_file=$RE0AUTH_CRYPTO__SIGNING_KEY_FILE
elif [ -n "${KEY_DIR:-}" ]; then
    signing_file=$KEY_DIR/signing-key.pem
else
    signing_file=$cfg_signing
fi

if [ -n "${CONNECTOR_SECRET_FILE:-}" ]; then
    vault_file=$CONNECTOR_SECRET_FILE
elif [ -n "${RE0AUTH_CRYPTO__CONNECTOR_SECRET_FILE:-}" ]; then
    vault_file=$RE0AUTH_CRYPTO__CONNECTOR_SECRET_FILE
else
    vault_file=$cfg_vault
fi

if [ -n "${MASTER_KEY_VERSION:-}" ]; then
    master_version=$MASTER_KEY_VERSION
elif [ -n "${RE0AUTH_CRYPTO__MASTER_KEY_VERSION:-}" ]; then
    master_version=$RE0AUTH_CRYPTO__MASTER_KEY_VERSION
elif [ -n "$cfg_version" ]; then
    master_version=$cfg_version
else
    master_version=1
fi

if [ -n "${RETIRED_MASTER_KEY_FILES:-}" ]; then
    retired_raw=$RETIRED_MASTER_KEY_FILES
elif [ -n "${RE0AUTH_CRYPTO__RETIRED_MASTER_KEY_FILES:-}" ]; then
    fail "请用配置文件或 RETIRED_MASTER_KEY_FILES 声明旧主密钥"
else
    retired_raw=$cfg_retired
fi

[ -n "$master_file" ] || fail "未找到主密钥文件；设置 MASTER_KEY_FILE 或 CONFIG"
[ -n "$signing_file" ] || fail "未找到签名密钥文件；设置 SIGNING_KEY_FILE 或 CONFIG"
is_uint "$master_version" || fail "master_key_version 非法: $master_version"
[ "$master_version" -gt 0 ] || fail "master_key_version 必须大于 0"

check_master_key "$master_file" "主密钥"
require_private "$master_file" "主密钥"
check_private_pem "$signing_file" "签名密钥"
require_private "$signing_file" "签名密钥"
signing_kid=$(key_kid "$signing_file") || fail "无法解析签名密钥: $signing_file"
is_kid "$signing_kid" || fail "签名密钥 kid 非法: $signing_kid"

retired_raw=$(printf '%s\n' "$retired_raw" | tr ';' '\n')
retired_list=""
seen_versions=" "
while IFS= read -r entry; do
    [ -n "$entry" ] || continue
    version=${entry%%:*}
    file=${entry#*:}
    [ "$file" != "$entry" ] || fail "旧主密钥条目缺路径: $entry"
    is_uint "$version" || fail "旧主密钥版本非法: $version"
    [ "$version" -gt 0 ] || fail "旧主密钥版本必须大于 0"
    [ "$version" -lt "$master_version" ] ||
        fail "旧主密钥版本 $version 必须小于 $master_version"
    case "$seen_versions" in
        *" $version "*) fail "旧主密钥版本重复: $version" ;;
    esac
    seen_versions="$seen_versions$version "
    check_master_key "$file" "旧主密钥 v$version"
    require_private "$file" "旧主密钥 v$version"
    retired_list="${retired_list}${version}:${file}
"
done <<EOF
$retired_raw
EOF

vault_state=""
if [ -n "$vault_file" ]; then
    if [ -f "$vault_file" ]; then
        require_private "$vault_file" "Connector vault"
        vault_state=present
    elif [ -e "$vault_file" ]; then
        fail "Connector vault 不是普通文件: $vault_file"
    else
        vault_state=absent
    fi
fi

[ -f "$DB" ] || fail "数据库不存在: $DB"

stamp=$(date +%Y%m%d%H%M%S)
final=$BACKUP_DIR/re0auth-$stamp
[ ! -e "$final" ] || fail "备份已存在: $final"
stage=$(mktemp -d "$BACKUP_DIR/.re0auth-$stamp.XXXXXX") ||
    fail "无法创建暂存目录"
mkdir "$stage/keys" || fail "无法创建密钥目录"

db_sql=$(printf '%s' "$stage/database.sqlite" | sed "s/'/''/g")
sqlite3 "$DB" ".backup '$db_sql'" || fail "SQLite 快照失败: $DB"

integrity=$(sqlite3 "$stage/database.sqlite" "PRAGMA integrity_check;" 2>/dev/null) ||
    fail "无法读取备份数据库"
[ "$integrity" = "ok" ] || fail "备份数据库完整性失败: $integrity"

kids_raw=$(sqlite3 "$stage/database.sqlite" \
    "SELECT kid FROM signing_keys ORDER BY kid;" 2>/dev/null) ||
    fail "读取 signing_keys 失败"
kids=$(printf '%s\n' "$kids_raw" | tr -d '\r')
for kid in $kids; do
    is_kid "$kid" || fail "数据库中的 kid 非法: $kid"
done

cp "$master_file" "$stage/keys/master.key" || fail "复制主密钥失败"
printf '%s\n' "$retired_list" | sed '/^$/d' | sort -n |
    while IFS= read -r entry; do
        version=${entry%%:*}
        file=${entry#*:}
        cp "$file" "$stage/keys/master-retired-$version.key" || exit 1
    done || fail "复制旧主密钥失败"

cp "$signing_file" "$stage/keys/signing-key.pem" || fail "复制签名密钥失败"

signing_dir=$(dirname "$signing_file")
published_list=""
for kid in $kids; do
    src=$signing_dir/$kid.pem
    if [ -f "$src" ]; then
        actual=$(key_kid "$src") || fail "无法解析签名密钥: $src"
        [ "$actual" = "$kid" ] || fail "签名密钥 kid 不匹配: $src"
        require_private "$src" "签名密钥 $kid"
        cp "$src" "$stage/keys/$kid.pem" || fail "复制签名密钥失败: $src"
        published_list="${published_list}${kid}
"
    elif [ "$kid" = "$signing_kid" ]; then
        :
    else
        fail "已发布签名密钥缺少私钥: $src"
    fi
done

if [ "$vault_state" = "present" ]; then
    cp "$vault_file" "$stage/connector-vault.json" || fail "复制 Connector vault 失败"
fi

{
    printf 'format=1\n'
    printf 'database=database.sqlite\n'
    printf 'master_key=keys/master.key\n'
    printf 'master_key_version=%s\n' "$master_version"
    printf '%s\n' "$retired_list" | sed '/^$/d' | sort -n |
        while IFS= read -r entry; do
            version=${entry%%:*}
            printf 'retired_key=%s:keys/master-retired-%s.key\n' "$version" "$version"
        done
    printf 'signing_key=keys/signing-key.pem\n'
    printf 'signing_key_kid=%s\n' "$signing_kid"
    printf '%s\n' "$published_list" | sed '/^$/d' | sort |
        while IFS= read -r kid; do
            printf 'published_key=%s:keys/%s.pem\n' "$kid" "$kid"
        done
    case "$vault_state" in
        present) printf 'vault=connector-vault.json\n' ;;
        absent) printf 'vault=absent\n' ;;
    esac
} > "$stage/manifest" || fail "写入 manifest 失败"

find "$stage" -type d -exec chmod 700 {} \; || fail "设置目录权限失败"
find "$stage" -type f -exec chmod 600 {} \; || fail "设置文件权限失败"

{
    printf '%s\n' database.sqlite keys/master.key keys/signing-key.pem manifest
    printf '%s\n' "$retired_list" | sed '/^$/d' | sort -n |
        while IFS= read -r entry; do
            version=${entry%%:*}
            printf 'keys/master-retired-%s.key\n' "$version"
        done
    printf '%s\n' "$published_list" | sed '/^$/d' | sort |
        while IFS= read -r kid; do
            printf 'keys/%s.pem\n' "$kid"
        done
    if [ "$vault_state" = "present" ]; then
        printf '%s\n' connector-vault.json
    fi
} | (
    cd "$stage" || exit 1
    while IFS= read -r file; do
        [ -f "$file" ] || exit 1
        sha256sum "$file" || exit 1
    done
) > "$stage/SHA256SUMS" || fail "生成校验和失败"
chmod 600 "$stage/SHA256SUMS" || fail "设置校验和权限失败"

(cd "$stage" && sha256sum -c SHA256SUMS >/dev/null) || fail "备份自检失败"

if mv -T "$stage" "$final" 2>/dev/null; then
    :
else
    [ ! -e "$final" ] || fail "备份已存在: $final"
    mv "$stage" "$final" || fail "提交备份失败"
fi
stage=""

rm -f "$tmp_dump"
tmp_dump=""

retired_count=$(printf '%s\n' "$retired_list" | sed '/^$/d' | wc -l | tr -d ' ')
published_count=$(printf '%s\n' "$published_list" | sed '/^$/d' | wc -l | tr -d ' ')

echo "备份完成: $final"
echo "  数据库      database.sqlite"
echo "  主密钥      keys/master.key (v$master_version)"
echo "  旧主密钥    $retired_count 把"
echo "  签名密钥    keys/signing-key.pem (kid $signing_kid)"
echo "  已发布密钥  $published_count 把"
case "$vault_state" in
    present) echo "  Connector   connector-vault.json" ;;
    absent) echo "  Connector   未落盘（空库）" ;;
esac
echo "  校验和      SHA256SUMS"
echo
echo "校验: cd $final && sha256sum -c SHA256SUMS"
echo "恢复演练: BACKUP_DIR=$BACKUP_DIR sh tools/restore-drill.sh $stamp"
