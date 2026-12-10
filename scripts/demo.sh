#!/usr/bin/env bash
#
# demo.sh - поднимает два узла P2PChat (alice и bob) для ручного тестования:
# инициализация, обмен invite-строками, запуск демонов и дымовой тест доставки.
#
# Использование:
#   scripts/demo.sh up [--fresh]   поднять узлы (с --fresh пересоздать данные)
#   scripts/demo.sh down           остановить демонов
#
# Настройка (переменные окружения):
#   DEMO_PASSWORD   мастер-пароль обоих узлов (по умолчанию "demo-password")
#   DEMO_ROOT       корень каталога данных (по умолчанию ./data)

set -euo pipefail
export LC_ALL=C

cd "$(dirname "$0")/.."

BIN=./p2pchat
ROOT=${DEMO_ROOT:-./data}
ALICE=$ROOT/demo-alice
BOB=$ROOT/demo-bob
PW=${DEMO_PASSWORD:-demo-password}

ALICE_P2P=127.0.0.1:8472
BOB_P2P=127.0.0.1:8473
ALICE_UI=127.0.0.1:8765
BOB_UI=127.0.0.1:8766

MODE=up
FRESH=0
for arg in "$@"; do
	case "$arg" in
	up) MODE=up ;;
	down) MODE=down ;;
	--fresh) FRESH=1 ;;
	*) echo "Неизвестный аргумент: $arg" >&2; exit 2 ;;
	esac
done

log() { printf '%s\n' "$*"; }
die() { printf 'Ошибка: %s\n' "$*" >&2; exit 1; }

stop_daemons() {
	local d pid
	for d in "$ALICE" "$BOB"; do
		pid=$d/daemon.pid
		if [ -f "$pid" ]; then
			kill "$(cat "$pid")" 2>/dev/null || true
			rm -f "$pid"
		fi
	done
}

# wait_api ждёт, пока локальный API начнёт отвечать на запрос с токеном.
wait_api() { # $1 = UI address, $2 = путь к файлу токена
	local i
	for ((i = 1; i <= 50; i++)); do
		if [ -f "$2" ] && curl -sf -o /dev/null \
			-H "Authorization: Bearer $(cat "$2")" \
			"http://$1/api/v1/whoami"; then
			return 0
		fi
		sleep 0.2
	done
	return 1
}

if [ "$MODE" = down ]; then
	stop_daemons
	log "Демоны остановлены."
	exit 0
fi

command -v curl >/dev/null 2>&1 || die "для smoke-теста нужен curl"

log "Сборка $BIN..."
go build -o "$BIN" ./cmd/p2pchat

if [ "$FRESH" = 1 ]; then
	rm -rf "$ALICE" "$BOB"
fi

# Проверка, что порты свободны. timeout защищает от зависшего connect,
# если SYN по какой-то причине не получает ответа.
for addr in "$ALICE_P2P" "$BOB_P2P" "$ALICE_UI" "$BOB_UI"; do
	if timeout 2 bash -c "(exec >/dev/tcp/${addr%%:*}/${addr##*:})" 2>/dev/null; then
		die "порт $addr уже занят"
	fi
done

if [ -f "$ALICE/vault.enc" ] && [ -f "$BOB/vault.enc" ]; then
	log "Узлы уже инициализированы, пропускаю init (--fresh пересоздаст данные)"
elif [ -f "$ALICE/vault.enc" ] || [ -f "$BOB/vault.enc" ]; then
	die "инициализирован только один узел; запусти с --fresh или удали каталог данных"
else
	log "Инициализация узлов..."
	printf '%s\n%s\n' "$PW" "$PW" | "$BIN" init --data-dir "$ALICE" >/dev/null
	printf '%s\n%s\n' "$PW" "$PW" | "$BIN" init --data-dir "$BOB" >/dev/null

	log "Обмен invite-строками..."
	inv_a=$(printf '%s\n' "$PW" | "$BIN" export-invite --data-dir "$ALICE" \
		--addr "$ALICE_P2P" | grep -o 'p2pchat1:[A-Za-z0-9_-]*')
	inv_b=$(printf '%s\n' "$PW" | "$BIN" export-invite --data-dir "$BOB" \
		--addr "$BOB_P2P" | grep -o 'p2pchat1:[A-Za-z0-9_-]*')
	if [ -z "$inv_a" ] || [ -z "$inv_b" ]; then
		die "не удалось получить invite-строку"
	fi
	"$BIN" add-contact --data-dir "$ALICE" --alias bob "$inv_b" >/dev/null
	"$BIN" add-contact --data-dir "$BOB" --alias alice "$inv_a" >/dev/null
fi

log "Запуск демонов..."
nohup "$BIN" daemon --data-dir "$ALICE" --listen "$ALICE_P2P" \
	--ui-addr "$ALICE_UI" <<<"$PW" >"$ALICE/daemon.log" 2>&1 &
echo $! >"$ALICE/daemon.pid"
nohup "$BIN" daemon --data-dir "$BOB" --listen "$BOB_P2P" \
	--ui-addr "$BOB_UI" <<<"$PW" >"$BOB/daemon.log" 2>&1 &
echo $! >"$BOB/daemon.pid"

if ! wait_api "$ALICE_UI" "$ALICE/daemon.token"; then
	stop_daemons
	tail -n 20 "$ALICE/daemon.log" >&2 || true
	die "демон alice не поднялся"
fi
if ! wait_api "$BOB_UI" "$BOB/daemon.token"; then
	stop_daemons
	tail -n 20 "$BOB/daemon.log" >&2 || true
	die "демон bob не поднялся"
fi

# Дымовой тест. Первое сообщение в диалоге может отправить только инициатор
# ratchet: сторона с лексикографически меньшим статическим X25519-ключом.
xa=$(printf '%s\n' "$PW" | "$BIN" whoami --data-dir "$ALICE" | awk '/^X25519:/ {print $2}')
xb=$(printf '%s\n' "$PW" | "$BIN" whoami --data-dir "$BOB" | awk '/^X25519:/ {print $2}')
if [[ "$xa" < "$xb" ]]; then
	from=alice; fdir=$ALICE; fui=$ALICE_UI; tui=$BOB_UI; fpeer=alice; tpeer=bob
else
	from=bob; fdir=$BOB; fui=$BOB_UI; tui=$ALICE_UI; fpeer=bob; tpeer=alice
fi

ftok=$(cat "$fdir/daemon.token")
if [ "$from" = alice ]; then
	ttok=$(cat "$BOB/daemon.token")
else
	ttok=$(cat "$ALICE/daemon.token")
fi

body="hello from demo.sh $(date +%s)"
log "Дымовой тест: $from -> $tpeer ..."
curl -sf -X POST -H "Authorization: Bearer $ftok" -H 'Content-Type: application/json' \
	-d "{\"to\":\"$tpeer\",\"body\":\"$body\"}" \
	"http://$fui/api/v1/messages" >/dev/null \
	|| { stop_daemons; die "не удалось отправить сообщение"; }

# Ждём доставки и delivered-ACK на стороне отправителя.
ok=0
for ((i = 1; i <= 50; i++)); do
	if curl -sf -H "Authorization: Bearer $ftok" \
		"http://$fui/api/v1/history?peer=$tpeer" | grep -q '"status":"delivered"'; then
		ok=1
		break
	fi
	sleep 0.2
done
[ "$ok" = 1 ] || { stop_daemons; die "сообщение не получило delivered за 10с"; }

# Проверяем, что сообщение видно у получателя.
curl -sf -H "Authorization: Bearer $ttok" \
	"http://$tui/api/v1/history?peer=$fpeer" | grep -q "$body" \
	|| { stop_daemons; die "сообщение не найдено в истории $tpeer"; }

log ""
log "Готово, оба узла работают."
log "  alice: UI http://$ALICE_UI  P2P $ALICE_P2P  токен: $ALICE/daemon.token"
log "  bob:   UI http://$BOB_UI    P2P $BOB_P2P    токен: $BOB/daemon.token"
log "  мастер-пароль узлов: $PW"
log "  дымовой тест пройден: $from -> $tpeer доставлено"
log "  логи: $ALICE/daemon.log, $BOB/daemon.log"
log "  остановка: scripts/demo.sh down"