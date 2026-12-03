#!/usr/bin/env sh
# 恢复演练：临时目录还原并校验。
set -eu
export LC_ALL=C

cd "$(dirname "$0")/.."

BACKUP_DIR=${BACKUP_DIR:-backups}
PORT=${PORT:-18081}
VERIFY_ONLY=0

if [ "$#" -gt 0 ] && [ "$1" = "--verify-only" ]; then
    VERIFY_ONLY=1
    shift
fi

if [ "$#" -gt 1 ]; then
    echo "用法: sh tools/restore-drill.sh [--verify-only] [备份目录|时间戳]" >&2
    exit 2
fi

ARG=${1:-}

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

check_mode() {
    case "$(uname -s)" in
        MINGW*|MSYS*|CYGWIN*) return 0 ;;
    esac
    mode=$(mode_of "$1")
    [ -n "$mode" ] || return 0
    [ "$mode" = "$2" ] || fail "$1 权限应为 $2，实际 $mode"
}

validate_master() {
    hex=$(tr -d '\r\n' < "$1")
    [ ${#hex} -eq 64 ] || fail "$2 不是 64 位 hex: $1"
    case "$hex" in
        *[!0-9a-fA-F]*) fail "$2 含非 hex 字符: $1" ;;
    esac
}

validate_pem() {
    [ -s "$1" ] || fail "$2 为空: $1"
    first=$(head -n 1 "$1" | tr -d '\r')
    [ "$first" = "-----BEGIN PRIVATE KEY-----" ] ||
        fail "$2 必须是 PKCS#8 PEM: $1"
}

key_kid() {
    if ! command -v openssl >/dev/null 2>&1; then
        return 1
    fi
    der=$work/.kid
    rm -f "$der"
    if ! openssl rsa -in "$1" -RSAPublicKey_out -outform DER -out "$der" 2>/dev/null; then
        rm -f "$der"
        return 1
    fi
    [ -s "$der" ] || {
        rm -f "$der"
        return 1
    }
    kid=$(sha256sum "$der" | cut -c1-16)
    rm -f "$der"
    [ ${#kid} -eq 16 ] || return 1
    printf '%s\n' "$kid"
}

copy_private() {
    [ -f "$1" ] || fail "缺少备份文件: $1"
    [ ! -L "$1" ] || fail "备份文件不能是符号链接: $1"
    cp "$1" "$2" || fail "复制失败: $1"
    chmod 600 "$2" || fail "设置权限失败: $2"
}

if [ -n "$ARG" ]; then
    case "$ARG" in
        --*) fail "未知选项: $ARG" ;;
        */*) backup=$ARG ;;
        *) backup=$BACKUP_DIR/re0auth-$ARG ;;
    esac
else
    latest=$(ls -1dt "$BACKUP_DIR"/re0auth-*/ 2>/dev/null | head -n 1 || true)
    [ -n "$latest" ] || fail "在 $BACKUP_DIR 下没有找到备份目录"
    backup=${latest%/}
fi
[ -d "$backup" ] || fail "备份不存在: $backup"
stamp=${backup%/}
stamp=${stamp##*/}
stamp=${stamp#re0auth-}

umask 077
work=""
tmp_work=$(mktemp -d 2>/dev/null) || true
if [ -n "$tmp_work" ]; then
    work=$tmp_work
else
    mkdir -p target || fail "无法创建临时目录"
    work=target/drill.$$
    mkdir "$work" || fail "无法创建临时目录: $work"
fi

pid=""
cleanup() {
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    if [ -n "$work" ]; then rm -rf "$work"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for file in manifest SHA256SUMS database.sqlite; do
    [ -f "$backup/$file" ] || fail "缺少备份文件: $backup/$file"
    [ ! -L "$backup/$file" ] || fail "备份文件不能是符号链接: $backup/$file"
done

unexpected=$(find "$backup" ! -type f ! -type d -print)
[ -z "$unexpected" ] || fail "备份含非普通文件: $unexpected"

awk '
    function bad(msg) {
        print "SHA256SUMS: " msg > "/dev/stderr"
        failed = 1
        exit 2
    }
    {
        sub(/\r$/, "")
        if (length($0) < 67) bad("行太短")
        hash = substr($0, 1, 64)
        sep = substr($0, 65, 2)
        path = substr($0, 67)
        if (hash !~ /^[0-9a-f]{64}$/ || sep != "  ") bad("格式错误")
        if (path ~ /\\/ || path ~ /^\// || path ~ /(^|\/)\.\.($|\/)/) bad("路径非法")
        if (path == "manifest" || path == "database.sqlite" ||
            path == "connector-vault.json") {
            ok = 1
        } else if (path ~ /^keys\/[A-Za-z0-9_-][A-Za-z0-9._-]*$/) {
            ok = 1
        } else {
            ok = 0
        }
        if (!ok) bad("未知文件")
        if (seen[path]++) bad("重复文件")
    }
    END { if (failed) exit 2 }
' "$backup/SHA256SUMS" || fail "SHA256SUMS 含非法路径"

hash_out=$(
    cd "$backup" || exit 1
    sha256sum -c SHA256SUMS 2>&1
) || {
    printf '%s\n' "$hash_out" >&2
    fail "备份哈希校验失败"
}

format=""
db_entry=""
master_entry=""
master_version=""
signing_entry=""
signing_kid=""
vault_state=""
retired_versions=""
published_kids=""

while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    key=${line%%=*}
    value=${line#*=}
    [ "$key" != "$line" ] || fail "manifest 行缺少 =: $line"
    case "$key" in
        format)
            [ -z "$format" ] || fail "manifest 字段重复: format"
            [ "$value" = "1" ] || fail "manifest 版本不支持: $value"
            format=$value
            ;;
        database)
            [ -z "$db_entry" ] || fail "manifest 字段重复: database"
            [ "$value" = "database.sqlite" ] || fail "manifest 数据库路径非法: $value"
            db_entry=$value
            ;;
        master_key)
            [ -z "$master_entry" ] || fail "manifest 字段重复: master_key"
            [ "$value" = "keys/master.key" ] || fail "manifest 主密钥路径非法: $value"
            master_entry=$value
            ;;
        master_key_version)
            [ -z "$master_version" ] || fail "manifest 字段重复: master_key_version"
            is_uint "$value" || fail "master_key_version 非法: $value"
            master_version=$value
            ;;
        retired_key)
            version=${value%%:*}
            stored=${value#*:}
            [ "$stored" != "$value" ] || fail "旧主密钥条目缺路径"
            is_uint "$version" || fail "旧主密钥版本非法: $version"
            [ "$stored" = "keys/master-retired-$version.key" ] ||
                fail "旧主密钥路径非法: $stored"
            retired_versions="${retired_versions}${version}
"
            ;;
        signing_key)
            [ -z "$signing_entry" ] || fail "manifest 字段重复: signing_key"
            [ "$value" = "keys/signing-key.pem" ] || fail "manifest 签名密钥路径非法: $value"
            signing_entry=$value
            ;;
        signing_key_kid)
            [ -z "$signing_kid" ] || fail "manifest 字段重复: signing_key_kid"
            is_kid "$value" || fail "signing_key_kid 非法: $value"
            signing_kid=$value
            ;;
        published_key)
            kid=${value%%:*}
            stored=${value#*:}
            [ "$stored" != "$value" ] || fail "已发布密钥条目缺路径"
            is_kid "$kid" || fail "已发布密钥 kid 非法: $kid"
            [ "$stored" = "keys/$kid.pem" ] || fail "已发布密钥路径非法: $stored"
            published_kids="${published_kids}${kid}
"
            ;;
        vault)
            [ -z "$vault_state" ] || fail "manifest 字段重复: vault"
            case "$value" in
                connector-vault.json|absent) vault_state=$value ;;
                *) fail "manifest vault 值非法: $value" ;;
            esac
            ;;
        *)
            fail "manifest 未知字段: $key"
            ;;
    esac
done < "$backup/manifest"

[ "$format" = "1" ] || fail "manifest 缺少 format"
[ "$db_entry" = "database.sqlite" ] || fail "manifest 缺少 database"
[ "$master_entry" = "keys/master.key" ] || fail "manifest 缺少 master_key"
is_uint "$master_version" || fail "manifest 缺少 master_key_version"
[ "$master_version" -gt 0 ] || fail "master_key_version 必须大于 0"
[ "$signing_entry" = "keys/signing-key.pem" ] || fail "manifest 缺少 signing_key"
is_kid "$signing_kid" || fail "manifest 缺少 signing_key_kid"

seen=" "
while IFS= read -r version; do
    [ -n "$version" ] || continue
    is_uint "$version" || fail "旧主密钥版本非法: $version"
    [ "$version" -gt 0 ] || fail "旧主密钥版本必须大于 0"
    [ "$version" -lt "$master_version" ] ||
        fail "旧主密钥版本 $version 必须小于 $master_version"
    case "$seen" in
        *" $version "*) fail "旧主密钥版本重复: $version" ;;
    esac
    seen="$seen$version "
    [ -f "$backup/keys/master-retired-$version.key" ] ||
        fail "缺少旧主密钥: v$version"
done <<EOF
$retired_versions
EOF

seen=" "
while IFS= read -r kid; do
    [ -n "$kid" ] || continue
    is_kid "$kid" || fail "已发布密钥 kid 非法: $kid"
    case "$seen" in
        *" $kid "*) fail "已发布密钥重复: $kid" ;;
    esac
    seen="$seen$kid "
    [ -f "$backup/keys/$kid.pem" ] || fail "缺少已发布密钥: $kid"
done <<EOF
$published_kids
EOF

case "$vault_state" in
    connector-vault.json)
        [ -f "$backup/connector-vault.json" ] || fail "缺少 Connector vault"
        ;;
    absent)
        [ ! -e "$backup/connector-vault.json" ] ||
            fail "manifest 声明 vault 缺失但文件存在"
        ;;
esac

{
    printf 'database.sqlite\n'
    printf 'keys/master.key\n'
    printf 'keys/signing-key.pem\n'
    printf 'manifest\n'
    printf '%s\n' "$retired_versions" | sed '/^$/d' |
        while IFS= read -r version; do
            printf 'keys/master-retired-%s.key\n' "$version"
        done
    printf '%s\n' "$published_kids" | sed '/^$/d' |
        while IFS= read -r kid; do
            printf 'keys/%s.pem\n' "$kid"
        done
    if [ "$vault_state" = "connector-vault.json" ]; then
        printf 'connector-vault.json\n'
    fi
} | sort > "$work/expected" || fail "生成文件清单失败"

awk '{ print substr($0, 67) }' "$backup/SHA256SUMS" |
    sort > "$work/listed" || fail "读取校验和清单失败"

(
    cd "$backup" || exit 1
    find . -type f ! -name SHA256SUMS -print |
        sed 's|^\./||' | sort
) > "$work/actual" || fail "读取备份文件清单失败"

if ! cmp -s "$work/expected" "$work/listed"; then
    diff -u "$work/expected" "$work/listed" >&2 || true
    fail "SHA256SUMS 与 manifest 文件集合不一致"
fi

if ! cmp -s "$work/expected" "$work/actual"; then
    diff -u "$work/expected" "$work/actual" >&2 || true
    fail "备份含多余或缺失文件"
fi

dirs=$(
    cd "$backup" || exit 1
    find . -mindepth 1 -type d -print | sed 's|^\./||' | sort
)
[ "$dirs" = "keys" ] || fail "备份目录结构异常: $dirs"

require_private "$backup" "备份目录"
require_private "$backup/keys" "密钥目录"
require_private "$backup/SHA256SUMS" "校验和文件"
while IFS= read -r file; do
    require_private "$backup/$file" "$file"
done < "$work/expected"

data=$work/data
keys=$data/keys
mkdir -p "$keys" || fail "无法创建还原目录"
chmod 700 "$work" "$data" "$keys" || fail "设置目录权限失败"

copy_private "$backup/database.sqlite" "$data/re0auth.db"
copy_private "$backup/keys/master.key" "$keys/master.key"
copy_private "$backup/keys/signing-key.pem" "$keys/signing-key.pem"

while IFS= read -r version; do
    [ -n "$version" ] || continue
    copy_private "$backup/keys/master-retired-$version.key" \
        "$keys/master-retired-$version.key"
done <<EOF
$retired_versions
EOF

while IFS= read -r kid; do
    [ -n "$kid" ] || continue
    copy_private "$backup/keys/$kid.pem" "$keys/$kid.pem"
done <<EOF
$published_kids
EOF

if [ "$vault_state" = "connector-vault.json" ]; then
    copy_private "$backup/connector-vault.json" "$keys/connector-secrets.json"
fi

check_mode "$data/re0auth.db" 600
check_mode "$keys/master.key" 600
check_mode "$keys/signing-key.pem" 600

validate_master "$keys/master.key" "主密钥"
validate_pem "$keys/signing-key.pem" "签名密钥"

while IFS= read -r version; do
    [ -n "$version" ] || continue
    validate_master "$keys/master-retired-$version.key" "旧主密钥 v$version"
done <<EOF
$retired_versions
EOF

if command -v openssl >/dev/null 2>&1; then
    actual=$(key_kid "$keys/signing-key.pem") || fail "无法解析签名密钥"
    [ "$actual" = "$signing_kid" ] || fail "签名密钥 kid 与 manifest 不匹配"
    while IFS= read -r kid; do
        [ -n "$kid" ] || continue
        actual=$(key_kid "$keys/$kid.pem") || fail "无法解析签名密钥: $kid"
        [ "$actual" = "$kid" ] || fail "签名密钥 kid 不匹配: $kid"
    done <<EOF
$published_kids
EOF
fi

integrity=$(sqlite3 "$data/re0auth.db" "PRAGMA integrity_check;" 2>/dev/null) ||
    fail "无法读取还原数据库"
[ "$integrity" = "ok" ] || fail "还原数据库完整性失败: $integrity"

kids_raw=$(sqlite3 "$data/re0auth.db" \
    "SELECT kid FROM signing_keys ORDER BY kid;" 2>/dev/null) ||
    fail "读取 signing_keys 失败"
db_kids=$(printf '%s\n' "$kids_raw" | tr -d '\r')
for kid in $db_kids; do
    is_kid "$kid" || fail "数据库中的 kid 非法: $kid"
done

printf '%s\n' "$db_kids" | sed '/^$/d' | sort > "$work/db_kids"
printf '%s\n' "$published_kids" | sed '/^$/d' | sort > "$work/published"

extra=$(comm -23 "$work/published" "$work/db_kids")
[ -z "$extra" ] || fail "备份含数据库未发布的签名密钥: $extra"

awk -v k="$signing_kid" '$0 != k' "$work/db_kids" > "$work/required"
missing=$(comm -23 "$work/required" "$work/published")
[ -z "$missing" ] || fail "缺少已发布签名密钥: $missing"

if [ "$vault_state" = "connector-vault.json" ]; then
    vault=$keys/connector-secrets.json
    [ -f "$vault" ] || fail "缺少还原后的 Connector vault"
    check_mode "$vault" 600
    size=$(wc -c < "$vault")
    if [ "$size" -gt 0 ]; then
        first=$(head -c 1 "$vault")
        last=$(tail -c 64 "$vault" | tr -d '[:space:]' | tail -c 1)
        [ "$first" = "{" ] || fail "Connector vault 不是 JSON 对象"
        [ "$last" = "}" ] || fail "Connector vault 不是 JSON 对象"
    fi
fi

retired_count=$(printf '%s\n' "$retired_versions" | sed '/^$/d' | wc -l | tr -d ' ')
published_count=$(printf '%s\n' "$published_kids" | sed '/^$/d' | wc -l | tr -d ' ')

if [ "$VERIFY_ONLY" = "1" ]; then
    echo "校验通过: $stamp"
    echo "  当前主密钥版本  $master_version"
    echo "  旧主密钥        $retired_count 把"
    echo "  已发布密钥      $published_count 把"
    case "$vault_state" in
        connector-vault.json) echo "  Connector       已还原" ;;
        absent) echo "  Connector       配置但未落盘" ;;
    esac
    exit 0
fi

if [ -n "${SERVER_BIN:-}" ]; then
    [ -x "$SERVER_BIN" ] || fail "SERVER_BIN 不可执行: $SERVER_BIN"
else
    command -v cargo >/dev/null 2>&1 || fail "缺少 cargo；也可设置 SERVER_BIN"
fi
command -v curl >/dev/null 2>&1 || fail "缺少 curl 命令"
is_uint "$PORT" || fail "PORT 非法: $PORT"

base_config=${BASE_CONFIG:-config.example.toml}
[ -f "$base_config" ] || fail "缺少基线配置: $base_config"

toml_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

retired_toml=""
sep=""
while IFS= read -r version; do
    [ -n "$version" ] || continue
    file=$keys/master-retired-$version.key
    retired_toml="${retired_toml}${sep}{ version = ${version}, file = \"$(toml_escape "$file")\" }"
    sep=", "
done <<EOF
$retired_versions
EOF

awk '
    /^[ \t]*\[/ {
        in_crypto = ($0 ~ /^[ \t]*\[[ \t]*crypto[ \t]*\]/)
        if (in_crypto) next
    }
    in_crypto { next }
    { print }
' "$base_config" > "$work/config.toml" || fail "生成演练配置失败"

{
    printf '\n[crypto]\n'
    printf 'master_key_file = "%s"\n' "$(toml_escape "$keys/master.key")"
    printf 'master_key_version = %s\n' "$master_version"
    printf 'signing_key_file = "%s"\n' "$(toml_escape "$keys/signing-key.pem")"
    printf 'retired_master_key_files = [%s]\n' "$retired_toml"
    if [ "$vault_state" = "connector-vault.json" ] || [ "$vault_state" = "absent" ]; then
        printf 'connector_secret_file = "%s"\n' \
            "$(toml_escape "$keys/connector-secrets.json")"
    fi
} >> "$work/config.toml" || fail "写入演练配置失败"

run_server() {
    if [ -n "${SERVER_BIN:-}" ]; then
        set -- "$SERVER_BIN" "$@"
    else
        set -- cargo run -q -p re0auth-server -- "$@"
    fi
    env -u RE0AUTH_ENCRYPTION_KEY \
        -u RE0AUTH_CRYPTO__MASTER_KEY_FILE \
        -u RE0AUTH_CRYPTO__SIGNING_KEY_FILE \
        -u RE0AUTH_CRYPTO__MASTER_KEY_VERSION \
        -u RE0AUTH_CRYPTO__RETIRED_MASTER_KEY_FILES \
        -u RE0AUTH_CRYPTO__CONNECTOR_SECRET_FILE \
        RE0AUTH_DATABASE__URL="sqlite://$data/re0auth.db" \
        RE0AUTH_SERVER__BIND="127.0.0.1:$PORT" \
        RE0AUTH_SERVER__ISSUER="http://127.0.0.1:$PORT" \
        "$@"
}

echo "[1/3] 校验配置"
run_server \
    --config "$work/config.toml" --check-config || fail "配置校验失败"

echo "[2/3] 启动服务"
run_server \
    --config "$work/config.toml" >"$work/server.log" 2>&1 &
pid=$!

echo "[3/3] 等待 readyz"
ready=0
tries=0
while [ "$tries" -lt 60 ]; do
    body=$(curl -sS -m 2 "http://127.0.0.1:$PORT/readyz" 2>/dev/null || true)
    if [ "$body" = "ready" ]; then
        ready=1
        break
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "服务已退出；日志尾部：" >&2
        tail -n 40 "$work/server.log" >&2 || true
        fail "恢复演练失败"
    fi
    tries=$((tries + 1))
    sleep 1
done

if [ "$ready" != "1" ]; then
    echo "readyz 未在 60 秒内就绪；日志尾部：" >&2
    tail -n 40 "$work/server.log" >&2 || true
    fail "恢复演练失败"
fi

kill "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true
pid=""

echo "  readyz 返回 ready"
echo "恢复演练通过: $stamp"
