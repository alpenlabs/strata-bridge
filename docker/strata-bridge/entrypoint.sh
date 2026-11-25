MODE="${MODE:-op}"
PARAMS_FILE="${PARAMS_FILE:-/app/params.toml}"
CONFIG_FILE="${CONFIG_FILE:-/app/config.toml}"

sleep 5 # wait for bitcoind to be ready

# Local development only: create the database on first start. Operators run
# "strata-bridge-dbtool init --write" themselves, so a misconfigured root never
# silently starts empty.
if [ "${DB_INIT:-0}" = "1" ]; then
    /usr/local/bin/strata-bridge-dbtool --config "$CONFIG_FILE" init --write
fi

/usr/local/bin/strata-bridge "$MODE" --params "$PARAMS_FILE" --config "$CONFIG_FILE"
