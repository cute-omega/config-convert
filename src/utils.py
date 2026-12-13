import asyncio
import base64
import re
import ssl
from collections.abc import Mapping, MutableMapping, Sequence
from copy import deepcopy
from fnmatch import fnmatchcase
from ipaddress import ip_address
from logging import Logger
from urllib.parse import urlparse

import aiohttp
import dns.asyncresolver
import dns.exception
import dns.message
import dns.rdatatype

from ExtendedDict import ExtendedDict
from header import JSON5Object, JSONValue, dns_query_timeout, skip_IPv6

__all__ = [
    "collect_resolvable_domains",
    "extract_ech_from_https_text",
    "fetch_shared_ech",
    "find_ech_preset_ip_conflicts",
    "fix_json5_invalid_escapes",
    "is_ipv6_address",
    "match_preset_key",
    "query_dns_records_async",
    "reconcile_ech_preset_ips",
    "resolve_pre_set_ip_list",
    "show_raw_text_for_debugging",
    "sort_json_object",
]


def is_ipv6_address(target: str) -> bool:
    # 处理形如 [240e::] 的格式
    if target.startswith("[") and target.endswith("]"):
        addr = target.strip("[]")
        try:
            return ip_address(addr).version == 6
        except ValueError:
            return False
    return False


def show_raw_text_for_debugging(name: str, msg: str, logger: Logger):
    logger.debug(f"{name} raw config text (truncated to 500 chars):")
    logger.debug(f"{msg[:500]}{'...(truncated)' if len(msg) > 500 else ''}")


async def query_dns_records_async(
    domain: str,
    record_type: str,
    nameserver: str,
    port: int | None = None,
    timeout: float = 5.0,
) -> list[str]:
    """使用指定 DNS 服务器异步查询指定类型的所有记录。"""

    record_rdatatype = dns.rdatatype.from_text(record_type)

    # 解析 nameserver（支持 URL 或 host[:port]），并根据协议前缀自动识别传输类型。
    parsed = urlparse(nameserver) if "://" in nameserver else None

    parsed_port = None
    host_for_connect = nameserver
    if parsed and parsed.scheme:
        if parsed.hostname:
            host_for_connect = parsed.hostname
        parsed_port = parsed.port
        scheme = parsed.scheme.lower()
    else:
        scheme = ""
        # 处理 host:port 和 [ipv6]:port
        h = nameserver
        if h.startswith("["):
            # [ipv6]:port or [ipv6]
            if "]" in h:
                end = h.find("]")
                host_for_connect = h[: end + 1]
                rest = h[end + 1 :]
                if rest.startswith(":"):
                    try:
                        parsed_port = int(rest[1:])
                    except Exception:
                        parsed_port = None
        else:
            if ":" in h and h.count(":") == 1:
                # host:port
                try:
                    host_part, port_part = h.rsplit(":", 1)
                    parsed_port = int(port_part)
                    host_for_connect = host_part
                except Exception:
                    host_for_connect = nameserver

    # 根据 nameserver 的协议前缀判断：
    # - https/http -> DoH（端口默认 443）
    # - tls -> DoT（端口默认 853）
    # - tcp -> 使用 TCP（端口默认 53）
    # - 无协议前缀 -> 默认 UDP（端口默认 53）
    if scheme in ("https", "http"):
        default_port = 443
        mode = "doh"
    elif scheme == "tls":
        default_port = 853
        mode = "dot"
    elif scheme == "tcp":
        default_port = 53
        mode = "tcp"
    else:
        default_port = 53
        mode = "udp"

    final_port = (
        port
        if port is not None
        else (parsed_port if parsed_port is not None else default_port)
    )

    # DoH 条件：显式 https/http URL
    if scheme in ("https", "http"):
        # DNS over HTTPS (DoH) - nameserver must be a full URL
        try:
            query = dns.message.make_query(domain, record_type)
            data = query.to_wire()
            headers = {"content-type": "application/dns-message"}
            timeout_obj = aiohttp.ClientTimeout(total=timeout)
            async with (
                aiohttp.ClientSession(timeout=timeout_obj) as sess,
                sess.post(nameserver, data=data, headers=headers) as resp,
            ):
                if resp.status != 200:
                    raise RuntimeError(
                        f"DoH request failed: {resp.status} {resp.reason}"
                    )
                resp_bytes = await resp.read()
            msg = dns.message.from_wire(resp_bytes)
        except aiohttp.ClientError as exc:
            raise RuntimeError(f"DoH request error: {exc}") from exc

    elif scheme == "tls" or final_port == 853:
        # DNS over TLS (DoT)
        async def _query_dot():
            host = host_for_connect
            ssl_ctx = ssl.create_default_context()

            # 建立 TLS 连接并发送 length-prefixed DNS over TCP
            reader, writer = await asyncio.open_connection(host, final_port, ssl=ssl_ctx)
            try:
                query = dns.message.make_query(domain, record_type)
                wire = query.to_wire()
                writer.write(len(wire).to_bytes(2, "big") + wire)
                await writer.drain()

                # 读取两字节长度
                len_bytes = await reader.readexactly(2)
                resp_len = int.from_bytes(len_bytes, "big")
                resp_bytes = await reader.readexactly(resp_len)
                return dns.message.from_wire(resp_bytes)
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

        msg = await asyncio.wait_for(_query_dot(), timeout=timeout)

    else:
        # 默认使用系统 UDP/TCP 解析（通过 dnspython 的 asyncresolver）
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = [host_for_connect]
        resolver.port = final_port
        resolver.timeout = timeout
        resolver.lifetime = timeout
        use_tcp = mode == "tcp"
        try:
            answer = await resolver.resolve(
                domain,
                record_type,
                tcp=use_tcp,
                lifetime=timeout,
            )
        except dns.exception.Timeout as exc:
            raise TimeoutError(
                f"DNS query timed out for {domain} {record_type} via {host_for_connect}:{final_port}"
            ) from exc

        return [r.to_text() for r in answer]

    # 从 dns.message 中抽取记录文本
    results: list[str] = []
    for rrset in getattr(msg, "answer", []):
        if rrset.rdtype == record_rdatatype:
            for rr in rrset:
                results.append(rr.to_text())
    return results


# HTTPS/SVCB 的 presentation 格式里 ech 参数形如 ech="AEX+..."。
_ECH_PARAM_RE = re.compile(r'ech\s*=\s*"([A-Za-z0-9+/=]+)"', re.IGNORECASE)


def extract_ech_from_https_text(text: str) -> str | None:
    """从 HTTPS(65) 记录的 presentation 文本里取 ech 参数。

    只接受能按 Base64 解码的非空值；格式不对时返回 None，调用方继续尝试
    其它 DNS 或保留旧值。
    """
    match = _ECH_PARAM_RE.search(str(text))
    if match is None:
        return None
    value = match.group(1)
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        return None
    if not raw:
        return None
    return value


async def fetch_shared_ech(
    public_name: str,
    nameservers: Sequence[str],
    timeout: float = dns_query_timeout,
) -> tuple[str | None, str | None]:
    """并发查询 shared ECH 配置，返回 (Base64 值, 命中的 DNS)。

    Cloudflare 的共享 ECHConfigList 会轮换，且部分网络会重置到加密 DNS 的
    TLS；这里把配置里的 ECH DNS 和可信 DoH 一起并发查询，取第一个有效结果。
    全部失败时返回 (None, None)，由调用方保留原值，不阻断构建。

    只接受加密 DNS（`https://` / `tls://`）：明文 UDP/TCP 的 HTTPS(65)
    记录可能被污染，不能用来决定 ECH 公钥。
    """
    encrypted = [
        str(nameserver)
        for nameserver in nameservers
        if str(nameserver).lower().startswith(("https://", "tls://"))
    ]
    if not public_name or not encrypted:
        return None, None

    async def query(nameserver: str):
        try:
            records = await asyncio.wait_for(
                query_dns_records_async(
                    public_name, "HTTPS", nameserver, timeout=timeout
                ),
                timeout=timeout,
            )
        except Exception:
            return None
        for text in records:
            value = extract_ech_from_https_text(text)
            if value is not None:
                return value
        return None

    results = await asyncio.gather(
        *(query(nameserver) for nameserver in encrypted),
        return_exceptions=True,
    )
    for nameserver, result in zip(encrypted, results):
        if isinstance(result, str) and result:
            return result, nameserver
    return None, None



# 可作为 DNS 查询目标的主机名（排除通配符、正则规则等非域名键）
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$"
)


def collect_resolvable_domains(config: ExtendedDict) -> list[str]:
    """挑出 server.intercepts 里能直接做 DNS 查询的域名键。

    跳过通配符（*.x.com）与正则规则（^/Homebrew/.*$、^.*(a|b)$）等非主机名键。
    """
    intercepts = config.get("server", {}).get("intercepts", {})
    return sorted(key for key in intercepts if _HOSTNAME_RE.match(key))


def _matches_pattern(domain: str, pattern: str) -> bool:
    """判断域名是否被某个 preSetIpList 键覆盖。

    上游配置里的键写法不统一：既有合法正则（^.*(youtube.com|...)$），
    也有 glob（*facebook.com、*.w.wiki —— 这些用 re 编译会抛错）。所以两种都试。
    """
    try:
        if re.search(pattern, domain):
            return True
    except re.error:
        pass
    return fnmatchcase(domain, pattern)


def _representative_host(pattern: str) -> str | None:
    """从一个域名键里取一个可用于匹配的具体主机名。

    只处理精确键、普通的 `*domain` / `*.domain`，以及 `^(.+\\.)?domain$`
    这类常见正则；无法确定具体主机（中间通配、复杂正则）时返回 None。
    """
    text = str(pattern).strip()
    if not text:
        return None
    if text.startswith("^"):
        text = re.sub(r"^\^\(.*?\)\?", "", text)
        text = text.removeprefix("^").removesuffix("$")
        text = text.replace("\\.", ".").replace("\\-", "-")
        if any(ch in text for ch in "[]()|?+\\{}"):
            return None
    text = text.lstrip("*").lstrip(".")
    if not text or "*" in text:
        return None
    return text


def _compile_preset_pattern(pattern: str) -> re.Pattern[str] | None:
    """把 `preSetIpList` 的键（精确 / glob / 正则）编译成匹配器。

    dev-sidecar 的 `domainMapRegexply` 对以 `^` 开头的键按正则处理，其余含 `*`
    的键按 glob 处理（`*` → `.*`），精确键按原样匹配。这里保持一致。
    """
    text = str(pattern)
    if text.startswith("."):
        text = f"*{text}"
    try:
        if text.startswith("^"):
            return re.compile(text)
        return re.compile("^" + re.escape(text).replace(r"\*", ".*") + "$")
    except re.error:
        return None


def _matches_ech_pattern(host: str, pattern: str) -> bool:
    """严格判断主机名是否被某个 ECH 域名规则覆盖（精确 / glob / 正则）。"""
    regex = _compile_preset_pattern(pattern)
    return regex is not None and regex.match(host) is not None


def _ech_probe_hosts(ech: Sequence) -> list[tuple[str, str]]:
    """为 ECH 规则生成用于检查的主机名（含子域探针）。

    只对本身覆盖子域的规则补探针；精确域名只检查自身。数字后缀（`foo1` /
    `foo123`）用于覆盖 `^foo[0-9]+\\.x\\.com$` 这类无法提取单一代表主机的正则。
    """
    probes: list[tuple[str, str]] = []
    seen: set[str] = set()
    for pattern in ech:
        base = _representative_host(str(pattern))
        if base is None:
            continue
        hosts = [base]
        if _matches_ech_pattern(f"foo.{base}", str(pattern)):
            hosts.extend(
                [
                    f"www.{base}",
                    f"api.{base}",
                    f"foo.{base}",
                    f"foo1.{base}",
                    f"foo123.{base}",
                    f"www1.{base}",
                    f"api1.{base}",
                ]
            )
        for host in hosts:
            if host in seen:
                continue
            seen.add(host)
            probes.append((str(pattern), host))
    return probes


def _has_alternation(text: str) -> bool:
    """判断正则里是否有字符类之外的 `|`。

    `[a|b]` 里的 `|` 是普通字符，不是多分支；只有字符类之外的 `|` 才表示
    另一条分支。简单扫描即可，不需要完整正则解析。
    """
    in_class = False
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "[":
            in_class = True
            continue
        if ch == "]":
            in_class = False
            continue
        if ch == "|" and not in_class:
            return True
    return False


def _looks_like_ech_subdomain_key(key: str, ech: Sequence) -> str | None:
    """判断一个无法提取代表主机的键是否看起来指向 ECH 域名的子域。

    例：`^foo[0-9]+\\.x\\.com$` 归一化后以 `.x.com` 结尾，返回 `x.com`。
    只认「点号 + ECH 基域名」的结尾，避免把 `notx.com` 或
    `^.*(youtube|x)\\.com$` 这类宽泛正则误删。

    含字符类之外 `|` 的多分支正则直接跳过：其中一个分支可能属于别的域名，
    按后缀删除会连带丢掉那条规则；这类键保留，由
    `find_ech_preset_ip_conflicts` 在最终配置上检查是否真的覆盖了 ECH 域名。
    """
    text = str(key).strip()
    if _has_alternation(text):
        return None
    text = text.rstrip("$").replace("\\.", ".").replace("\\-", "-")
    for pattern in ech:
        base = _representative_host(str(pattern))
        if base is None:
            continue
        # 只有覆盖子域的 ECH 规则才适用；精确规则（如 greasyfork.org）
        # 不应该把 foo.greasyfork.org 的预设删掉。
        if not _matches_ech_pattern(f"foo.{base}", str(pattern)):
            continue
        # 只有单分支键会走到这里；含 | 的键已在上面返回 None。
        if text == base or text.endswith(f".{base}"):
            return base
    return None


def match_preset_key(preset: Mapping, host: str) -> str | None:
    """按 dev-sidecar 的优先级找出 `preSetIpList` 里对该主机生效的键。

    顺序与 `mitmproxy/src/utils/util.match.js` 一致：精确键 → `*.host` / `*host`
    快速匹配 → 正则/glob 列表（按配置里的先后顺序）。

    值为 `null` 的键在运行时会被 `matchHostname` 跳过，这里也必须跳过，
    否则会把「已禁用」的键误判成生效键，阻断后面的有效回退。
    """
    if host in preset and preset[host] is not None:
        return host
    for fast_key in (f"*.{host}", f"*{host}"):
        if fast_key in preset and preset[fast_key] is not None:
            return fast_key
    for key in preset:
        if key in (f"*.{host}", f"*{host}"):
            continue
        if preset[key] is None:
            continue
        regex = _compile_preset_pattern(str(key))
        if regex is not None and regex.match(host):
            return str(key)
    return None


def reconcile_ech_preset_ips(source: ExtendedDict, official: ExtendedDict) -> int:
    """让官方配置决定 ECH 域名的预设 IP，避免上游把可靠 IP 覆盖掉。

    背景：上游（Sheas Cealer 等）按 hosts 工具的用法给出 IP，可能早已失效，也不适配
    dev-sidecar 的 ECH 策略。dev-sidecar 的 `matchHostname` 会让精确键和 `*.domain`
    优先于官方的正则键（如 `^(.+\\.)?x\\.com$`），于是上游的旧 IP 会盖掉官方 IP。

    处理规则（只改 `source`，官方配置与 manual 不受影响）：
    - 值为 `null` 的键是显式禁用，运行时不会命中，原样保留；
    - 键与官方生效键同名：用官方的值整体替换，丢掉上游追加的 IP；
    - 键的代表主机属于 ECH 域名、但不是官方生效键：删除该键，让官方键接管。
      这条同时覆盖精确键、`*.host`/`*host` 快速键，以及 `^foo\\.x\\.com$`
      这类会抢先匹配 ECH 子域名的上游正则键。

    Returns:
        int: 实际调整的键数量
    """
    src_preset = source.get("server", {}).get("preSetIpList")
    official_server = official.get("server", {})
    off_preset = official_server.get("preSetIpList")
    # 只有同时位于 ech.preSetIpDomains 的 ECH 域名才会在运行时使用预设 IP；
    # 其它 ECH 域名一律走 ECH 专用 DNS，不受上游 preSetIpList 影响。
    ech = official_server.get("dns", {}).get("ech", {}).get("preSetIpDomains")
    if not isinstance(src_preset, MutableMapping):
        return 0
    if not isinstance(off_preset, Mapping) or not isinstance(ech, Sequence):
        return 0

    changed = 0
    for key in list(src_preset):
        if src_preset[key] is None:
            continue
        host = _representative_host(str(key))
        if host is None:
            # 无法提取单一主机，但键本身以 `.x.com` 这类 ECH 子域结尾：
            # 例如 ^foo[0-9]+\.x\.com$。按基域名判断它是否会覆盖 ECH 域名。
            host = _looks_like_ech_subdomain_key(str(key), ech)
        if host is None:
            continue
        if not any(_matches_ech_pattern(host, str(pattern)) for pattern in ech):
            continue
        official_key = match_preset_key(off_preset, host)
        if official_key is None:
            continue

        if str(key) == official_key:
            official_value = off_preset[official_key]
            if dict(src_preset[key] or {}) != dict(official_value or {}):
                src_preset[key] = deepcopy(official_value)
                changed += 1
        else:
            del src_preset[key]
            changed += 1
    return changed


def find_ech_preset_ip_conflicts(
    config: ExtendedDict, official: ExtendedDict
) -> list[tuple[str, str, str | None, str | None]]:
    """检查 ECH 域名最终生效的预设 IP 是否与官方配置一致。

    检查范围包括 ECH 规则的基域名和子域探针，以及最终配置里所有代表主机属于
    ECH 的键，因此 `^foo\\.x\\.com$` 这类上游正则不会漏掉。

    只报告「权威层提供了 IP、但最终生效的不是它」的情况；权威层没有预设 IP 的域名
    允许上游补充。返回 (ECH 域名规则, 主机名, 最终生效键, 权威生效键)。
    """
    final_preset = config.get("server", {}).get("preSetIpList")
    official_server = official.get("server", {})
    off_preset = official_server.get("preSetIpList")
    # 只检查运行时真正会用预设 IP 的 ECH 域名（ech.preSetIpDomains）。
    ech = official_server.get("dns", {}).get("ech", {}).get("preSetIpDomains")
    if not isinstance(final_preset, Mapping):
        return []
    if not isinstance(off_preset, Mapping) or not isinstance(ech, Sequence):
        return []

    hosts: dict[str, str] = {}
    for pattern, host in _ech_probe_hosts(ech):
        hosts.setdefault(host, pattern)
    # 最终配置里可能还有别的子域键（如 ^bar\.x\.com$），一并纳入检查。
    for key in final_preset:
        host = _representative_host(str(key))
        if host is None or host in hosts:
            continue
        for pattern in ech:
            if _matches_ech_pattern(host, str(pattern)):
                hosts[host] = str(pattern)
                break

    conflicts: list[tuple[str, str, str | None, str | None]] = []
    for host, pattern in hosts.items():
        official_key = match_preset_key(off_preset, host)
        if official_key is None:
            continue
        final_key = match_preset_key(final_preset, host)
        if final_key is not None and dict(final_preset[final_key] or {}) == dict(
            off_preset[official_key] or {}
        ):
            continue
        conflicts.append((pattern, host, final_key, official_key))
    return conflicts



async def resolve_pre_set_ip_list(
    config: ExtendedDict,
    nameservers: Sequence[str],
    timeout: float = dns_query_timeout,
) -> tuple[int, int]:
    """用可信 DNS 并发解析 config 中 server.intercepts 的域名，把 IP 补进 server.preSetIpList。

    - 只补缺：preSetIpList 中**已被现有键覆盖**的域名一律不动。覆盖判定同时支持正则与 glob
      两种写法（上游两种混用），因此不会和已有的正则规则打架。
    - skip_IPv6 为真时只查 A 记录，否则同时查 A 与 AAAA。
    - 各可信 DNS 的查询结果取并集去重；单个查询失败只跳过该条，不影响其它域名。
      可信 DNS 选的是国外大厂，在 GitHub Actions 节点上不存在污染。

    Returns:
        tuple[int, int]: (尝试解析的域名数, 实际写入 preSetIpList 的域名数)
    """
    domains = collect_resolvable_domains(config)
    if not domains or not nameservers:
        return len(domains), 0

    record_types = ["A"] if skip_IPv6 else ["A", "AAAA"]

    async def query(domain: str, record_type: str, nameserver: str) -> tuple[str, list[str]]:
        try:
            records = await query_dns_records_async(
                domain, record_type, nameserver, timeout=timeout
            )
        except Exception:  # 单个 DNS 不可用不应中断整体
            records = []
        return domain, records

    results = await asyncio.gather(
        *(
            query(domain, record_type, nameserver)
            for domain in domains
            for record_type in record_types
            for nameserver in nameservers
        )
    )

    resolved: dict[str, list[str]] = {}
    for domain, records in results:
        bucket = resolved.setdefault(domain, [])
        for ip in records:
            if ip not in bucket:
                bucket.append(ip)

    pre_set_ip_list = config.setdefault("server", {}).setdefault("preSetIpList", {})
    existing_keys = list(pre_set_ip_list)  # 快照：新增的键不参与后续判定
    added = 0
    for domain, ips in resolved.items():
        if not ips:
            continue
        if any(_matches_pattern(domain, key) for key in existing_keys):
            continue  # 只补缺：已被现有键（含正则/glob）覆盖
        pre_set_ip_list[domain] = dict.fromkeys(ips, True)
        added += 1
    return len(domains), added


def sort_json_object(obj: JSON5Object) -> JSONValue:
    """递归排序 Mapping 的键：按 key 长度降序，长度相同按字典序升序。

    接受 ExtendedDict / dict / list / 标量；返回值类型为 JSONValue，即
    纯 JSON 容器（dict / list / 标量），不含 ExtendedDict，可直接交给 json.dump 序列化。
    """

    if isinstance(obj, Mapping):

        def sort_key(item):
            k = item[0]
            k_str = k if isinstance(k, str) else str(k)
            return (-len(k_str), k_str)

        sorted_items = sorted(obj.items(), key=sort_key)
        return {k: sort_json_object(v) for k, v in sorted_items}

    if isinstance(obj, list):
        return [sort_json_object(item) for item in obj]

    return obj


# JSON5 字符串里合法的转义字符（\\ 后跟这些字符时按 JSON5 语义处理）
_JSON5_LEGAL_ESCAPES = set("\"'\\/bfnrtv0xu")


def fix_json5_invalid_escapes(text: str) -> tuple[str, list[tuple[int, str]]]:
    """修复 JSON5 字符串里的非法单反斜杠转义，避免正则丢反斜杠。

    JSON5 规定 ``\\`` 后跟非法转义字符时忽略反斜杠：``"^(.+\\\\.)?x\\\\.com$"``
    会解析成 ``^(.+.)?x.com$``，正则因此变宽（``www.okx.com`` 也能命中）。
    这里在解析前把这类非法转义改写成 ``\\\\<char>``，让反斜杠保留。

    只处理字符串字面量内部的非法转义，跳过注释；``\\b``、``\\n``、``\\t`` 等
    合法转义无法区分「正则意图」与「字符转义」，保持原样（需要配置作者自己写双反斜杠）。

    Returns:
        (修复后的文本, [(行号, 被吞掉的字符), ...])
    """
    out: list[str] = []
    fixes: list[tuple[int, str]] = []
    line = 1
    i = 0
    quote: str | None = None
    n = len(text)

    while i < n:
        ch = text[i]

        if quote is not None:
            if ch == "\\":
                nxt = text[i + 1] if i + 1 < n else ""
                if nxt in ("\n", "\r", "\u2028", "\u2029"):
                    # 续行转义，合法
                    out.append(ch)
                    out.append(nxt)
                    if nxt == "\r" and i + 2 < n and text[i + 2] == "\n":
                        out.append("\n")
                        line += 1
                        i += 3
                    else:
                        line += 1
                        i += 2
                    continue
                if nxt and nxt not in _JSON5_LEGAL_ESCAPES:
                    out.append("\\\\")
                    fixes.append((line, nxt))
                    i += 1
                    continue
                out.append(ch)
                if nxt:
                    out.append(nxt)
                i += 2
                continue

            if ch == quote:
                quote = None
            elif ch == "\n":
                line += 1
            out.append(ch)
            i += 1
            continue

        if text.startswith("//", i):
            end = i + 2
            while end < n and text[end] not in ("\n", "\r", "\u2028", "\u2029"):
                end += 1
            if end >= n:
                out.append(text[i:])
                break
            out.append(text[i:end])
            i = end
            continue

        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                out.append(text[i:])
                break
            segment = text[i : end + 2]
            line += segment.count("\n")
            out.append(segment)
            i = end + 2
            continue

        if ch in ("\"", "'"):
            quote = ch
        elif ch == "\n":
            line += 1
        out.append(ch)
        i += 1

    return "".join(out), fixes
