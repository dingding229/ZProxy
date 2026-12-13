#!/usr/bin/env bash
# F3 自动备份与恢复端到端联调脚本（所有编译/运行在测试服务器执行，通过 env.sh 自动加锁排队）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-f3-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 60 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 60 $DEV_AGENT 2>&1 || true" >&2
  exit 1
}

wait_applied() {
  local node_id="$1"
  local cookie_file="$2"
  local expected_rev="${3:-}"
  for i in $(seq 1 40); do
    local nj
    nj="$(remote "curl -fsS -b $cookie_file $BASE_URL/api/nodes/$node_id" 2>/dev/null || true)"
    if [ -n "$nj" ] && printf '%s' "$nj" | python3 -c "
import json, sys
d = json.load(sys.stdin)
rev = d.get('revision', 0)
app = d.get('applied_rev', 0)
exp = '$expected_rev'
ok = d.get('online') is True and rev > 0 and app == rev
if exp:
    ok = ok and app == int(exp)
sys.exit(0 if ok else 1)
"; then
      printf '%s' "$nj" | python3 -c 'import json,sys; print(json.load(sys.stdin)["applied_rev"])'
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "[1/7] Cleaning previous dev environment, building, starting master & agent..."
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/cookies2.txt $DEVDATA/bad.db.gz && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-f3 >/dev/null
"$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login failed: HTTP $LOGIN_CODE"

CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-f3-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: debug
EOF"
"$(dirname "$0")/up.sh" $DEV_AGENT

echo "[2/7] Creating users, inbound, and manual backup..."
USER_A="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"f3-user-a\",\"note\":\"keep\"}' $BASE_URL/api/users")"
USER_B="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"f3-user-b\",\"note\":\"will-delete\"}' $BASE_URL/api/users")"
USER_A_ID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_B_ID="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"f3-socks\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":18110,\"settings\":{\"udp\":true},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-f3-plan" "$USER_A_ID" "$USER_B_ID" >/dev/null

REV_BEFORE="$(wait_applied "$NODE_ID" $DEVDATA/cookies.txt)" || fail "initial config was not applied"
echo "  initial applied_rev=$REV_BEFORE"

BK_RESP="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/backups")"
BACKUP_NAME="$(printf '%s' "$BK_RESP" | python3 -c 'import json,sys; d=json.load(sys.stdin)["file"]; assert d["type"]=="manual" and d["size"]>0; print(d["name"])')"
echo "  created manual backup: $BACKUP_NAME"

# 验证流式下载
DL_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $DEVDATA/cookies.txt $BASE_URL/api/backups/$BACKUP_NAME/download")"
[ "$DL_CODE" = "200" ] || fail "download backup failed: HTTP $DL_CODE"

echo "[3/7] Deleting user f3-user-b and verifying revision changed..."
DEL_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/users/$USER_B_ID")"
[ "$DEL_CODE" = "200" ] || fail "delete user failed: HTTP $DEL_CODE"

REV_AFTER_DEL="$(wait_applied "$NODE_ID" $DEVDATA/cookies.txt)" || fail "post-delete config was not applied"
[ "$REV_AFTER_DEL" != "$REV_BEFORE" ] || fail "expected revision to change after deleting user ($REV_AFTER_DEL == $REV_BEFORE)"
echo "  post-delete applied_rev=$REV_AFTER_DEL"

echo "[4/7] Restoring from backup, verifying password check, old session invalidation, user recovery, and agent resync..."
WRONG_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X POST -b $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"name\":\"$BACKUP_NAME\",\"password\":\"wrong-pass\"}' \
  $BASE_URL/api/backups/restore")"
[ "$WRONG_CODE" = "403" ] || fail "expected 403 for wrong restore password, got HTTP $WRONG_CODE"

RESTORE_RESP="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"name\":\"$BACKUP_NAME\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/backups/restore")"
PRE_RESTORE_NAME="$(printf '%s' "$RESTORE_RESP" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"] is True and d["relogin_required"] is True and d["pre_restore_backup"]; print(d["pre_restore_backup"])')"
echo "  restored ok, pre_restore_backup=$PRE_RESTORE_NAME"

# 旧会话必须失效（401）
OLD_ME_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $DEVDATA/cookies.txt $BASE_URL/api/auth/me")"
[ "$OLD_ME_CODE" = "401" ] || fail "expected old session to return 401 after restore, got HTTP $OLD_ME_CODE"

# 重新登录
LOGIN2_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies2.txt \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/login")"
[ "$LOGIN2_CODE" = "200" ] || fail "re-login after restore failed: HTTP $LOGIN2_CODE"

# 用户回来了
USERS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies2.txt $BASE_URL/api/users")"
printf '%s' "$USERS_JSON" | python3 -c '
import json, sys
names = sorted(u["name"] for u in json.load(sys.stdin)["users"])
assert names == ["f3-user-a", "f3-user-b"], f"unexpected users: {names}"
' || fail "users were not restored properly"

# Agent 重连后配置的 revision 与恢复前一致
REV_RESTORED="$(wait_applied "$NODE_ID" $DEVDATA/cookies2.txt "$REV_BEFORE")" || fail "agent did not reconnect with restored revision $REV_BEFORE"
echo "  agent reconnected with applied_rev=$REV_RESTORED (matches $REV_BEFORE)"

echo "[5/7] Uploading corrupt backup file and verifying 400 + data unchanged..."
remote "printf 'not-a-valid-gzip-or-sqlite' > $DEVDATA/bad.db.gz"
NO_CSRF_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X POST -b $DEVDATA/cookies2.txt \
  -F 'password=$ADMIN_PASS' \
  -F 'file=@$DEVDATA/bad.db.gz' \
  $BASE_URL/api/backups/restore")"
[ "$NO_CSRF_CODE" = "403" ] || fail "expected 403 for multipart upload without X-ZProxy-Request header, got HTTP $NO_CSRF_CODE"

BAD_UP_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X POST -b $DEVDATA/cookies2.txt \
  -H 'X-ZProxy-Request: 1' \
  -F 'password=$ADMIN_PASS' \
  -F 'file=@$DEVDATA/bad.db.gz' \
  $BASE_URL/api/backups/restore")"
[ "$BAD_UP_CODE" = "400" ] || fail "expected 400 for corrupt upload, got HTTP $BAD_UP_CODE"

USERS_AFTER_BAD="$(remote "curl -fsS -b $DEVDATA/cookies2.txt $BASE_URL/api/users")"
printf '%s' "$USERS_AFTER_BAD" | python3 -c '
import json, sys
names = sorted(u["name"] for u in json.load(sys.stdin)["users"])
assert names == ["f3-user-a", "f3-user-b"], f"unexpected users after bad upload: {names}"
' || fail "users changed after corrupt upload"

echo "[6/7] Scheduling auto backup in ~1 minute and verifying execution + keep=2 pruning..."
# 在备份目录预置 3 个旧自动备份文件（用于验证 keep=2 清理且不删手动备份）
remote "mkdir -p $DEVDATA/master/backups && \
  touch -t 202601010400 $DEVDATA/master/backups/zproxy-20260101-040000.db.gz && \
  touch -t 202601020400 $DEVDATA/master/backups/zproxy-20260102-040000.db.gz && \
  touch -t 202601030400 $DEVDATA/master/backups/zproxy-20260103-040000.db.gz && \
  chmod 600 $DEVDATA/master/backups/zproxy-2026010*.db.gz"

# 计算主控时区（Asia/Shanghai, UTC+8）约 1 分钟后的 HH:MM 与目标 epoch
TARGET_INFO="$(remote "python3 -c '
import datetime, time
tz = datetime.timezone(datetime.timedelta(hours=8))
now = datetime.datetime.now(tz)
# 若当前秒数 >= 50，取 +2 分钟避免跨分钟竞态；否则取 +1 分钟
delta_min = 2 if now.second >= 50 else 1
target = (now + datetime.timedelta(minutes=delta_min)).replace(second=0, microsecond=0)
print(target.strftime(\"%H:%M\"), int(target.timestamp()))
'")"
TARGET_TIME="${TARGET_INFO%% *}"
TARGET_EPOCH="${TARGET_INFO##* }"
echo "  setting auto backup time=$TARGET_TIME (epoch=$TARGET_EPOCH), keep=2"

remote "curl -fsS -X PUT -b $DEVDATA/cookies2.txt -H 'Content-Type: application/json' \
  -d '{\"enabled\":true,\"time\":\"$TARGET_TIME\",\"keep\":2}' \
  $BASE_URL/api/backups/settings >/dev/null"

AUTO_OK=0
for i in $(seq 1 130); do
  BK_LIST="$(remote "curl -fsS -b $DEVDATA/cookies2.txt $BASE_URL/api/backups")"
  if printf '%s' "$BK_LIST" | python3 -c "
import json, sys
d = json.load(sys.stdin)
lr = d.get('last_result')
if not lr or not lr.get('success') or lr.get('time', 0) < int('$TARGET_EPOCH'):
    sys.exit(1)
files = d.get('files', [])
auto_files = [f['name'] for f in files if f['type'] == 'auto']
manual_files = {f['name'] for f in files if f['type'] == 'manual'}
assert len(auto_files) == 2, f'expected 2 auto files after keep=2 pruning, got {auto_files}'
assert '$BACKUP_NAME' in manual_files, f'manual backup $BACKUP_NAME was unexpectedly deleted'
assert '$PRE_RESTORE_NAME' in manual_files, f'pre-restore backup $PRE_RESTORE_NAME was unexpectedly deleted'
print('auto_files:', auto_files)
" 2>/dev/null; then
    AUTO_OK=1
    break
  fi
  sleep 2
done
[ "$AUTO_OK" = "1" ] || fail "scheduled auto backup did not complete or keep=2 pruning failed"

echo "[7/7] Verifying audit logs and secret hygiene..."
AUDIT_JSON="$(remote "curl -fsS -b $DEVDATA/cookies2.txt '$BASE_URL/api/audit-logs?limit=50'")"
printf '%s' "$AUDIT_JSON" | python3 -c '
import json, sys
actions = {item["action"] for item in json.load(sys.stdin).get("logs", [])}
required = {"backup.restore", "backup.settings_update", "backup.auto"}
missing = required - actions
if missing:
    print("missing audit actions:", sorted(missing), file=sys.stderr)
    sys.exit(1)
' || fail "audit logs missing expected backup actions"

if remote "docker logs $DEV_MASTER 2>&1 | grep -Fq '$ADMIN_PASS'"; then
  fail "master logs leaked admin password"
fi

echo "PASS"
