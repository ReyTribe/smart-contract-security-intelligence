from scsi import early_warning, monitor

IMPL_A = "0x" + "0" * 24 + "a" * 40
IMPL_B = "0x" + "0" * 24 + "b" * 40
OWNER = "0x" + "0" * 24 + "c" * 40


def fake_chain(state):
    def call(url, method, params):
        if method == "eth_blockNumber":
            return hex(state.get("block", 100))
        if method == "eth_getBlockByNumber":
            return state.get("blocks", {}).get(int(params[0], 16), {"transactions": []})
        if method == "eth_getTransactionReceipt":
            return state.get("receipts", {}).get(params[0], {})
        if method == "eth_getLogs":
            if "topics" not in params[0]:  # early warning: every event the contract emitted
                return state.get("emitted", [])
            if params[0]["topics"][0] == monitor.TRANSFER_TOPIC:
                return state.get("transfers", [])
            state["log_query"] = params[0]
            return state.get("logs", [])
        if method == "eth_getCode":
            return state["code"]
        if method == "eth_getBalance":
            return hex(state["balance"])
        if method == "eth_getStorageAt":
            return state["impl"] if params[1] == monitor.SLOTS["implementation"] else "0x" + "0" * 64
        if method == "eth_call":
            if params[0]["data"] == monitor.CALLS["owner"]:
                return OWNER
            if params[0]["data"].startswith("0x70a08231"):
                return hex(state.get("token_balance", 0))
            if params[0]["data"] == monitor.LATEST_ROUND_DATA and "answer" in state:
                words = [1, state["answer"], 0, state["updated_at"], 1]
                return "0x" + "".join(f"{w:064x}" for w in words)
            raise RuntimeError("execution reverted")  # no paused()
    return call


def test_baseline_then_alerts_on_upgrade_and_drain(tmp_path, monkeypatch):
    monkeypatch.delenv("SCSI_RPC_MAINNET", raising=False)
    mon = monitor.Monitor(tmp_path)
    mon.add("mainnet", "0x" + "1" * 40, "Vault proxy")
    chain = {"code": "0x6080", "balance": 100, "impl": IMPL_A}
    assert mon.check(fake_chain(chain)) == []  # first check records the baseline
    assert mon.state()["mainnet:0x" + "1" * 40].values == {
        "implementation": "0x" + "a" * 40, "admin": None, "beacon": None, "owner": "0x" + "c" * 40}

    chain.update(impl=IMPL_B, balance=10)
    alerts = mon.check(fake_chain(chain))
    assert {(a.kind, a.severity) for a in alerts} == {("implementation", "high"), ("balance", "critical")}
    assert mon.alerts()[0]["label"] == "Vault proxy"
    assert "publicnode" not in (tmp_path / "alerts.jsonl").read_text()  # RPC URLs are never stored


def test_rpc_errors_keep_the_baseline_and_bad_input_is_rejected(tmp_path):
    mon = monitor.Monitor(tmp_path)
    watch = mon.add("base", "0x" + "2" * 40)
    chain = {"code": "0x60", "balance": 5, "impl": "0x0"}
    mon.check(fake_chain(chain))

    def down(url, method, params):
        raise OSError("connection refused")

    alerts = mon.check(down)
    assert [a.kind for a in alerts] == ["error"] and mon.state()[watch.key].code_hash
    chain["code"] = "0x"
    assert [a.message for a in mon.check(fake_chain(chain))] == ["contract code removed (self-destruct?)"]
    for chain_name, address in [("mainnet", "0x123"), ("nochain", "0x" + "3" * 40)]:
        try:
            mon.add(chain_name, address)
        except ValueError:
            continue
        raise AssertionError("expected a ValueError")
    assert mon.remove(watch.key) and mon.watchlist() == []


def test_webhook_gets_non_info_alerts_only_when_configured(monkeypatch):
    alert = monitor.Alert("t", "mainnet:0x1", "Vault", "owner", "high", "a", "b", "owner changed: a -> b")
    sent = []
    monkeypatch.delenv("SCSI_MONITOR_WEBHOOK", raising=False)
    assert monitor.notify([alert], post=lambda url, body: sent.append(body)) is False
    monkeypatch.setenv("SCSI_MONITOR_WEBHOOK", "https://hooks.example/secret")
    assert monitor.notify([alert], post=lambda url, body: sent.append((url, body))) is True
    assert sent[0][0] == "https://hooks.example/secret" and b"[high] Vault: owner changed" in sent[0][1]

    def broken(url, body):
        raise OSError("down")

    assert monitor.notify([alert], post=broken) is False


def test_admin_events_between_checks_are_reported(tmp_path):
    mon = monitor.Monitor(tmp_path)
    mon.add("mainnet", "0x" + "5" * 40, "Token")
    chain = {"code": "0x60", "balance": 1, "impl": "0x0", "block": 100}
    mon.check(fake_chain(chain))
    granted = "0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0d"
    chain.update(block=120, logs=[{"topics": [granted, "0x" + "0" * 64, "0x" + "0" * 24 + "e" * 40,
                                              "0x" + "0" * 24 + "f" * 40],
                                   "blockNumber": hex(110), "transactionHash": "0xabc"}])
    alerts = mon.check(fake_chain(chain))
    assert chain["log_query"]["fromBlock"] == hex(101) and chain["log_query"]["toBlock"] == hex(120)
    assert [(a.kind, a.severity) for a in alerts] == [("event", "high")]
    assert alerts[0].message.startswith("RoleGranted(") and "0x" + "e" * 40 in alerts[0].message


def test_large_outflows_and_oracle_moves(tmp_path, monkeypatch):
    mon = monitor.Monitor(tmp_path)
    mon.add("mainnet", "0x" + "6" * 40, "Feed and treasury")
    now = int(__import__("time").time())
    chain = {"code": "0x60", "balance": 1, "impl": "0x0", "block": 10, "answer": 2000_00000000, "updated_at": now}
    mon.check(fake_chain(chain))
    token = "0x" + "7" * 40
    chain.update(block=20, answer=1500_00000000, token_balance=40, transfers=[
        {"address": token, "topics": [monitor.TRANSFER_TOPIC, "0x" + "0" * 24 + "6" * 40, "0x" + "0" * 64],
         "data": "0x" + f"{60:064x}"}])
    alerts = mon.check(fake_chain(chain))
    kinds = {(a.kind, a.severity) for a in alerts}
    assert ("outflow", "critical") in kinds and ("oracle", "high") in kinds
    assert any("60% of its" in a.message for a in alerts)

    chain.update(block=30, transfers=[], updated_at=now - 2 * 86400)
    assert [(a.kind, a.severity) for a in mon.check(fake_chain(chain))] == [("oracle", "medium")]
    chain.update(block=40)
    assert mon.check(fake_chain(chain)) == []  # stale alert fires once


def test_early_warning_flags_exploit_deploy_flash_loan_and_probing(tmp_path):
    vault = "0x" + "1" * 40
    attacker, other = "0x" + "a" * 40, "0x" + "e" * 40
    mon = monitor.Monitor(tmp_path)
    mon.add("avalanche", vault, "USDC pool")
    chain = {"code": "0x6080", "balance": 0, "impl": "0x0", "block": 100}
    mon.check(fake_chain(chain))

    deploy = {"hash": "0xd1", "from": attacker, "to": None, "nonce": "0x1", "input": "0x6080" + "00" * 12 + "1" * 40}
    unrelated = {"hash": "0xd2", "from": other, "to": None, "nonce": "0x50", "input": "0x6080deadbeef"}
    probes = [{"hash": f"0xb{i}", "from": attacker, "to": vault, "nonce": hex(2 + i), "input": "0x"} for i in range(3)]
    flash_log = {"topics": [next(iter(early_warning.FLASH_LOANS))]}
    chain.update(block=110, blocks={105: {"transactions": [deploy, unrelated]}, 107: {"transactions": probes}},
                 emitted=[{"transactionHash": "0xf1"}],
                 receipts={"0xf1": {"from": attacker, "to": "0x" + "c" * 40, "status": "0x1", "logs": [flash_log]},
                           **{p["hash"]: {"from": attacker, "to": vault, "status": "0x0", "logs": []} for p in probes}})
    alerts = mon.check(fake_chain(chain))
    found = {(a.kind, a.severity) for a in alerts}
    assert found == {("deploy", "high"), ("flashloan", "high"), ("probe", "medium")}
    flash = next(a for a in alerts if a.kind == "flashloan")
    assert "Aave V3" in flash.message and "through contract 0x" + "c" * 40 in flash.message


def test_early_warning_scan_is_bounded(tmp_path):
    vault = "0x" + "1" * 40
    mon = monitor.Monitor(tmp_path)
    mon.add("mainnet", vault)
    chain = {"code": "0x6080", "balance": 0, "impl": "0x0", "block": 100}
    mon.check(fake_chain(chain))
    asked = []

    def counting(url, method, params):
        if method == "eth_getBlockByNumber":
            asked.append(int(params[0], 16))
        return fake_chain(chain)(url, method, params)

    chain["block"] = 100 + early_warning.MAX_SCAN_BLOCKS + 50
    alerts = mon.check(counting)
    assert len(asked) == early_warning.MAX_SCAN_BLOCKS and min(asked) == 151
    assert [a.kind for a in alerts] == ["early-warning"]
