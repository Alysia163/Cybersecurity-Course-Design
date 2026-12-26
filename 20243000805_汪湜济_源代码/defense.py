"""在 Linux 透明网桥上执行 MAC 准入和分级防御。"""

from __future__ import annotations

import argparse
import errno
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from enum import StrEnum
import json
import logging
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import subprocess
import sys
import time
import uuid


LOG = logging.getLogger("mac_defense")
INTERFACE = re.compile(r"[a-zA-Z0-9_.-]{1,15}")
MAC_ADDRESS = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


class Mode(StrEnum):
    # 运行模式决定普通违规帧在哪里丢弃。
    STANDALONE = "standalone"
    CISCO_EXTENSION = "cisco-extension"


class State(StrEnum):
    RESTRICT = "restrict"    # 普通状态，执行基础准入。
    ISOLATED = "isolated"    # 隔离状态，暂停双向转发。
    PROBATION = "probation"  # 试运行状态，受保护入口仅放行已登记地址。


@dataclass(frozen=True)
class Limits:
    sample_seconds: int = 1
    window_seconds: int = 5
    violation_threshold: int = 4
    escalation_samples: int = 3
    recovery_max_violations: int = 0
    recovery_samples: int = 3
    isolation_seconds: int = 8
    max_isolation_seconds: int = 60
    blacklist_hits: int = 3
    blacklist_evidence_seconds: int = 20
    blacklist_seconds: int = 30
    max_tracked_macs: int = 4096

    def __post_init__(self):
        for name, value in vars(self).items():
            if type(value) is not int or value < (0 if name == "recovery_max_violations" else 1):
                raise ValueError(f"invalid setting: {name}")
        if self.window_seconds < self.sample_seconds:
            raise ValueError("window_seconds must be at least sample_seconds")
        if not self.recovery_max_violations < self.violation_threshold <= self.max_tracked_macs:
            raise ValueError("thresholds must satisfy recovery < escalation <= max_tracked_macs")
        if self.isolation_seconds > self.max_isolation_seconds:
            raise ValueError("isolation_seconds exceeds max_isolation_seconds")
        if self.blacklist_hits < 2:
            raise ValueError("blacklist_hits must require at least two observation periods")
        if self.blacklist_evidence_seconds < self.sample_seconds * (self.blacklist_hits - 1):
            raise ValueError("blacklist_evidence_seconds is too short to collect the configured hits")


def is_unicast(mac: str) -> bool:
    return bool(MAC_ADDRESS.fullmatch(mac)) and mac != "00:00:00:00:00:00" and not int(mac[:2], 16) & 1


@dataclass(frozen=True)
class PortConfig:
    # 基础端口安全：登记地址、最大数量及动态学习开关。
    secure_macs: frozenset[str]
    maximum_macs: int
    dynamic_learning: bool


@dataclass(frozen=True)
class Config:
    bridge: str
    links: tuple[tuple[str, str], ...]
    ports: dict[str, PortConfig]
    queue_number: int
    limits: Limits

    @classmethod
    def from_dict(cls, data: dict, mode: Mode) -> Config:
        if not isinstance(data, dict) or set(data) != {"bridge", "links", "ports", "queue_number", "limits"}:
            raise ValueError("expected bridge, links, ports, queue_number and limits")
        bridge = data["bridge"]
        pairs = data["links"]
        if not isinstance(bridge, str) or not INTERFACE.fullmatch(bridge):
            raise ValueError("invalid bridge name")
        if not isinstance(pairs, list) or not pairs:
            raise ValueError("links must contain at least one pair")
        links = []
        for pair in pairs:
            if not isinstance(pair, list) or len(pair) != 2:
                raise ValueError("each link must contain two interfaces")
            if any(not isinstance(name, str) or not INTERFACE.fullmatch(name) for name in pair):
                raise ValueError("invalid interface name in links")
            if bridge in pair or pair[0] == pair[1]:
                raise ValueError("each link must join two distinct bridge members")
            links.append(tuple(sorted(pair)))
        if len(set(links)) != len(links):
            raise ValueError("duplicate link")

        members = {name for pair in links for name in pair}
        if not isinstance(data["ports"], dict) or not data["ports"] or not data["ports"].keys() <= members:
            raise ValueError("ports must identify at least one protected link member")
        if any(not set(pair).intersection(data["ports"]) for pair in links):
            raise ValueError("each link must have at least one protected member")
        ports = {}
        for name, entry in data["ports"].items():
            if not isinstance(entry, dict) or set(entry) != {"secure_macs", "maximum_macs", "dynamic_learning"}:
                raise ValueError(f"{name}: expected secure_macs, maximum_macs and dynamic_learning")
            addresses = entry["secure_macs"]
            maximum = entry["maximum_macs"]
            dynamic = entry["dynamic_learning"]
            if not isinstance(addresses, list) or any(not isinstance(mac, str) for mac in addresses):
                raise ValueError(f"{name}: secure_macs must be a list of MAC strings")
            secure = frozenset(mac.lower() for mac in addresses)
            if len(secure) != len(addresses) or any(not is_unicast(mac) for mac in secure):
                raise ValueError(f"{name}: expected distinct unicast MAC addresses")
            if type(maximum) is not int or maximum < 1 or len(secure) > maximum or type(dynamic) is not bool:
                raise ValueError(f"{name}: invalid admission settings")
            # 思科扩展模式以交换机的完整静态地址清单为判定依据。
            if mode == Mode.CISCO_EXTENSION and (dynamic or len(secure) != maximum):
                raise ValueError(f"{name}: Cisco mode requires the full static Cisco MAC list and matching limit")
            ports[name] = PortConfig(secure, maximum, dynamic)

        queue = data["queue_number"]
        if type(queue) is not int or not 0 <= queue <= 65535:
            raise ValueError("queue_number must be in 0..65535")
        if not isinstance(data["limits"], dict):
            raise ValueError("limits must be a JSON object")
        return cls(bridge, tuple(links), ports, queue, Limits(**data["limits"]))


@dataclass
class Evidence:
    hits: int
    sample: int
    first_at: float


@dataclass
class Port:
    config: PortConfig
    secure: set[str] = field(init=False)
    violations: OrderedDict[str, float] = field(default_factory=OrderedDict)
    evidence: OrderedDict[str, Evidence] = field(default_factory=OrderedDict)
    blacklist: dict[str, float] = field(default_factory=dict)
    counters: Counter[str] = field(default_factory=Counter)
    dropped: int = 0
    state: State = State.RESTRICT
    overflow_until: float = 0.0
    abnormal_since: float | None = None
    consecutive_high: int = 0
    consecutive_quiet: int = 0
    isolation_until: float = 0.0
    next_isolation_seconds: int = 0

    def __post_init__(self):
        self.secure = set(self.config.secure_macs)

    def count_violations(self, now: float, limits: Limits) -> int:
        # 字典按最近出现时间排序，从最早记录开始清除窗口外地址。
        while self.violations and next(iter(self.violations.values())) <= now - limits.window_seconds:
            self.violations.popitem(last=False)
        # 地址记录达到容量上限时，将该窗口视为超过升级阈值。
        if now < self.overflow_until:
            return limits.max_tracked_macs + 1
        return len(self.violations)


class Policy:
    """逐帧给出放行或丢弃结论，由内核执行。"""

    def __init__(self, config: Config, mode: Mode, now: float):
        self.config = config
        self.mode = mode
        self.limits = config.limits
        self.ports = {name: Port(port) for name, port in config.ports.items()}
        self.next_sample = now + self.limits.sample_seconds
        self.sample = 0

    def _observe(self, name: str, mac: str, now: float) -> None:
        # 扩展一：按入口维护滑动窗口，同一违规 MAC 只占一个位置。
        port = self.ports[name]
        port.count_violations(now, self.limits)
        if mac in port.violations:
            # 重复源只更新时间并移到末尾，窗口地址数量保持不变。
            port.violations.move_to_end(mac)
            port.violations[mac] = now
        elif len(port.violations) < self.limits.max_tracked_macs:
            port.violations[mac] = now
        else:
            port.overflow_until = now + self.limits.window_seconds

        count = port.count_violations(now, self.limits)
        if count >= self.limits.violation_threshold and port.abnormal_since is None:
            port.abnormal_since = now
        # 扩展四：同一 MAC 每个观测周期最多累计一次，临时封禁到期后移除。
        if port.blacklist.get(mac, 0) > now:
            return
        evidence = port.evidence.get(mac)
        # 证据期从首次记录开始计算，届满后重新累计。
        if evidence is None or now - evidence.first_at >= self.limits.blacklist_evidence_seconds:
            evidence = Evidence(0, -1, now)
        # 一个观测周期内的重复帧最多提供一次违规证据。
        if evidence.sample == self.sample:
            return
        evidence.hits += 1
        evidence.sample = self.sample
        if evidence.hits >= self.limits.blacklist_hits and len(port.blacklist) < self.limits.max_tracked_macs:
            port.blacklist[mac] = now + self.limits.blacklist_seconds
            port.evidence.pop(mac, None)
            LOG.info("ingress=%s event=blacklisted mac=%s hits=%d ttl_s=%d", name, mac,
                     evidence.hits, self.limits.blacklist_seconds)
        else:
            if mac not in port.evidence and len(port.evidence) >= self.limits.max_tracked_macs:
                port.evidence.popitem(last=False)
            port.evidence[mac] = evidence
            port.evidence.move_to_end(mac)

    def _change(self, name: str, state: State, now: float, reason: str) -> None:
        port = self.ports[name]
        previous = port.state
        port.state = state
        # 切换状态后分别重新累计升级周期和恢复周期。
        port.consecutive_high = port.consecutive_quiet = 0
        if state == State.ISOLATED:
            # 再次进入隔离时延长等待时间，最多达到配置的上限。
            hold = port.next_isolation_seconds or self.limits.isolation_seconds
            port.isolation_until = now + hold
            port.next_isolation_seconds = min(hold * 2, self.limits.max_isolation_seconds)
        elif state == State.RESTRICT:
            port.next_isolation_seconds = 0
        duration = 0.0 if port.abnormal_since is None else now - port.abnormal_since
        LOG.info("ingress=%s state=%s->%s reason=%s high_window_s=%.2f hold_s=%.2f",
                 name, previous, state, reason, duration,
                 port.isolation_until - now if state == State.ISOLATED else 0.0)

    def tick(self, now: float) -> None:
        if now < self.next_sample:
            return
        self.sample += 1
        self.next_sample = now + self.limits.sample_seconds
        for name, port in self.ports.items():
            count = port.count_violations(now, self.limits)
            high = count >= self.limits.violation_threshold
            if not high:
                port.abnormal_since = None
            expired = [mac for mac, expiry in port.blacklist.items() if expiry <= now]
            for mac in expired:
                del port.blacklist[mac]
            if expired:
                LOG.info("ingress=%s event=blacklist_expired count=%d", name, len(expired))
            # 扩展三：隔离期满后试运行，复发则重新隔离，稳定后恢复普通状态。
            if port.state == State.ISOLATED:
                if now >= port.isolation_until:
                    self._change(name, State.PROBATION, now, "minimum_hold_elapsed")
            elif port.state == State.PROBATION:
                if high:
                    self._change(name, State.ISOLATED, now, "probation_failed")
                else:
                    quiet = count <= self.limits.recovery_max_violations
                    # 处于恢复阈值与升级阈值之间时，保持试运行并重新累计恢复周期。
                    port.consecutive_quiet = port.consecutive_quiet + 1 if quiet else 0
                    if port.consecutive_quiet >= self.limits.recovery_samples:
                        self._change(name, State.RESTRICT, now, "probation_passed")
            else:
                # 扩展二：普通状态连续多个周期达到阈值时，升级为链路隔离。
                port.consecutive_high = port.consecutive_high + 1 if high else 0
                if port.consecutive_high >= self.limits.escalation_samples:
                    self._change(name, State.ISOLATED, now, "sustained_violations")
            if port.counters or count:
                LOG.info("ingress=%s state=%s distinct_in_window=%d dropped_total=%d period_counts=%s",
                         name, port.state, count, port.dropped, dict(port.counters))
            port.counters.clear()

    def decide(self, ingress: str, egress: str, mac: str, now: float) -> bool:
        self.tick(now)
        if tuple(sorted((ingress, egress))) not in self.config.links or not is_unicast(mac):
            return False
        port = self.ports.get(ingress)
        peer = self.ports.get(egress)
        # 任一端处于隔离状态时，这条链路的两个方向均停止转发。
        isolated = any(p is not None and p.state == State.ISOLATED for p in (port, peer))
        if port is None:
            if isolated:
                peer.counters["drop_reverse_isolation"] += 1
                peer.dropped += 1
            return not isolated

        known = mac in port.secure
        blacklisted = port.blacklist.get(mac, 0) > now
        # 学习名额逐帧检查，窗口计数不影响地址数量上限。
        capacity = len(port.secure) < port.config.maximum_macs
        can_learn = port.config.dynamic_learning and capacity
        basic_violation = not known and not can_learn
        if basic_violation:
            # 在丢弃前记录违规，隔离期间仍能观察异常是否持续。
            self._observe(ingress, mac, now)
            blacklisted = port.blacklist.get(mac, 0) > now

        if isolated:
            reason = "drop_isolation"
        elif blacklisted:
            reason = "drop_blacklist"
        elif known:
            return True
        elif port.state == State.PROBATION:
            # 试运行期间暂缓学习原本可准入的新地址，这类帧不计违规。
            reason = "drop_probation"
        elif can_learn:
            # 普通状态：启用动态学习且有剩余名额时，登记新地址。
            port.secure.add(mac)
            LOG.info("ingress=%s event=learned mac=%s secure_count=%d", ingress, mac, len(port.secure))
            return True
        elif self.mode == Mode.CISCO_EXTENSION:
            # 普通违规帧由下游思科端口丢弃，独立模式在本机丢弃。
            if port.counters["deferred_to_cisco_restrict"] == 0:
                LOG.info("ingress=%s egress=%s mac=%s reason=deferred_to_cisco_restrict",
                         ingress, egress, mac)
            port.counters["deferred_to_cisco_restrict"] += 1
            return True
        else:
            reason = "drop_admission"

        if port.counters[reason] == 0:
            LOG.info("ingress=%s egress=%s mac=%s reason=%s", ingress, egress, mac, reason)
        # 记录本程序主动丢弃；交给 Cisco restrict 的帧单独计数。
        port.counters[reason] += 1
        port.dropped += 1
        return False


def example_config() -> dict:
    return {
        "bridge": "br-gns3",
        "links": [["eth0", "eth1"]],
        "ports": {"eth0": {
            "secure_macs": ["00:50:79:66:68:00", "00:50:79:66:68:01"],
            "maximum_macs": 2,
            "dynamic_learning": False,
        }},
        "queue_number": 260,
        "limits": vars(Limits()),
    }


def validate_linux(config: Config) -> dict[int, str]:
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("run on Kali Linux with sudo")
    brif = Path("/sys/class/net", config.bridge, "brif")
    if not brif.is_dir():
        raise ValueError(f"{config.bridge} is not a Linux bridge")
    names = {name for pair in config.links for name in pair}
    for name in names:
        if not (brif / name).is_dir():
            raise ValueError(f"{name} is not a member of {config.bridge}")
    return {socket.if_nametoindex(name): name for name in names}


def nft_rules(config: Config, table: str) -> str:
    # 只将配置链路的双向转发帧送入 NFQUEUE，等待 Python 给出判定。
    rules = [
        f"create table bridge {table}",
        f"add chain bridge {table} inspect {{ type filter hook forward priority -190; policy accept; }}",
    ]
    for a, b in config.links:
        for ingress, egress in ((a, b), (b, a)):
            rules.append(f'add rule bridge {table} inspect iifname "{ingress}" oifname "{egress}" '
                         f"counter queue num {config.queue_number}")
    return "\n".join(rules) + "\n"


def run(config: Config, mode: Mode) -> None:
    indices = validate_linux(config)
    try:
        from netfilterqueue import NetfilterQueue, COPY_META
    except ImportError as error:
        raise RuntimeError("the Python NetfilterQueue package is required on Kali") from error
    policy = Policy(config, mode, time.monotonic())
    queue = NetfilterQueue()
    table = "mac_defense_" + uuid.uuid4().hex[:16]
    stopping = False
    installed = False
    bound = False
    packet_error = None

    def stop(_signum, _frame):
        nonlocal stopping
        stopping = True

    def verdict(packet):
        nonlocal packet_error, stopping
        if stopping:
            packet.drop()
            return
        try:
            ingress = indices.get(packet.physindev) or indices.get(packet.indev)
            egress = indices.get(packet.physoutdev) or indices.get(packet.outdev)
            source = packet.get_hw()
            if ingress is None or egress is None or not source or len(source) not in (6, 8):
                raise RuntimeError("bridge NFQUEUE did not supply both ports and the Ethernet source")
            # 部分绑定返回固定八字节字段，以太网地址使用前六字节。
            if policy.decide(ingress, egress, source[:6].hex(":"), time.monotonic()):
                packet.accept()
            else:
                packet.drop()
        except Exception as error:
            packet.drop()
            packet_error = error
            stopping = True

    previous = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        # 先绑定队列再安装规则，使进入队列的帧已有对应处理回调。
        queue.bind(config.queue_number, verdict, max_len=1024, mode=COPY_META)
        bound = True
        subprocess.run(["nft", "-f", "-"], input=nft_rules(config, table),
                       text=True, check=True)
        installed = True
        LOG.info("mode=%s bridge=%s table=%s queue=%d", mode, config.bridge, table, config.queue_number)
        with selectors.DefaultSelector() as selector:
            selector.register(queue.get_fd(), selectors.EVENT_READ)
            while not stopping:
                # 无报文时也按时检查隔离期限和黑名单到期时间。
                policy.tick(time.monotonic())
                if selector.select(max(0, policy.next_sample - time.monotonic())):
                    try:
                        queue.run(block=False)
                    except OSError as error:
                        if error.errno != errno.ENOBUFS:
                            raise
                        LOG.warning("event=queue_overflow kernel_drops_possible=true")
        if packet_error:
            raise RuntimeError(f"packet processing stopped: {packet_error}") from packet_error
    finally:
        try:
            if installed:
                # 退出时只删除本次运行创建的表。
                subprocess.run(["nft", "delete", "table", "bridge", table], check=True)
        finally:
            if bound:
                queue.unbind()
            for sig, handler in previous.items():
                signal.signal(sig, handler)


def main(mode: Mode) -> int:
    parser = argparse.ArgumentParser(description=f"MAC flood defence: {mode}")
    options = parser.add_mutually_exclusive_group(required=True)
    options.add_argument("--config", type=Path, help="load JSON settings and start the defence")
    options.add_argument("--print-example", action="store_true", help="print example JSON and exit")
    args = parser.parse_args()
    if args.print_example:
        print(json.dumps(example_config(), indent=2))
        return 0
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        data = json.loads(args.config.read_text(encoding="utf-8-sig"))
        run(Config.from_dict(data, mode), mode)
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.CalledProcessError) as error:
        LOG.error("%s", error)
        return 1
    return 0
