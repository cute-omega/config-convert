import argparse
import asyncio
import logging
from collections.abc import Mapping, MutableMapping
from copy import deepcopy
from datetime import datetime, timedelta, timezone

from json5 import load

from Config import (
    GithubConfig,
    LocalConfig,
    MemoryConfig,
    RemoteConfig,
    SheasCealerConfig,
)
from ExtendedDict import ExtendedDict
from header import (
    TRUSTED_DNS_SERVERS,
    dns_config_id,
    excluded_domains_path,
    final_config_dns_path,
    final_config_path,
    manual_path,
    xget_config_path,
)
from utils import (
    fetch_shared_ech,
    find_ech_preset_ip_conflicts,
    reconcile_ech_preset_ips,
    resolve_pre_set_ip_list,
)
from verify_host import probe_and_fill_verify_host

logger = logging.getLogger(__name__)

# 官方配置的 GitHub 源（公开仓库，默认分支 main）：GithubConfig 会自动尝试 GITHUB_MIRRORS 镜像。
# 历史教训：原自定义域名源 https://ds-official-config.bestar.de5.net/remote_config.json5
# 在 GitHub Actions 节点上一直拉取失败，而失败被下面的回退静默吞掉 —— 症状是"只由官方配置提供"
# 的字段（help 帮助中心内容最典型）永久冻结在最后一次成功拉取的状态，工作流却仍然 success。
OFFICIAL_CONFIG_PATH = "Blue-Frontier/dev-sidecar-config/raw/main/remote_config.json5"


def _ech_dns_candidates(config: ExtendedDict) -> list[str]:
    """ECH 共享配置的查询目标：配置里的 ech.dns 优先，其后是可信 DoH。

    只返回加密 DNS；明文 UDP/TCP 的 HTTPS(65) 记录可能被污染，不能用来
    决定 ECH 公钥。
    """
    dns = config.get("server", {}).get("dns", {})
    ech = dns.get("ech", {}) if isinstance(dns, Mapping) else {}
    providers = dns.get("providers", {}) if isinstance(dns, Mapping) else {}
    servers: list[str] = []
    provider_name = ech.get("dns") if isinstance(ech, Mapping) else None
    if provider_name and isinstance(providers, Mapping):
        provider = providers.get(provider_name, {})
        server = provider.get("server") if isinstance(provider, Mapping) else None
        if isinstance(server, str) and server.strip():
            servers.append(server.strip())
    for server in (
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
        "https://1.1.1.1/dns-query",
        "https://9.9.9.9/dns-query",
        *TRUSTED_DNS_SERVERS,
    ):
        if not str(server).lower().startswith(("https://", "tls://")):
            continue
        if server not in servers:
            servers.append(server)
    return servers


def _refresh_shared_ech(config: ExtendedDict) -> None:
    """刷新 server.dns.ech.sharedConfig，失败时保留原值。

    Cloudflare 会轮换共享 ECHConfigList，官方配置里的值只是快照。这里在每次
    生成时尝试一次；查询不稳定或网络被重置时只记警告，不阻断构建。
    """
    ech = config.get("server", {}).get("dns", {}).get("ech", {})
    if not isinstance(ech, MutableMapping):
        logger.warning("ECH sharedConfig 刷新跳过：server.dns.ech 不是对象")
        return
    public_name = str(ech.get("publicName") or "").strip()
    if not public_name:
        logger.warning("ECH sharedConfig 刷新跳过：未配置 publicName")
        return
    value, source = asyncio.run(
        fetch_shared_ech(public_name, _ech_dns_candidates(config))
    )
    if value:
        ech["sharedConfig"] = value
        logger.info(
            f"ECH sharedConfig 已刷新：public_name={public_name}, "
            f"source={source}, bytes={len(value)}"
        )
    else:
        logger.warning(
            f"ECH sharedConfig 刷新失败：{public_name} 的 HTTPS 记录"
            f"在所有 DNS 上都没有可用 ech 参数，保留原值"
        )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    parser.add_argument(
        "--xget",
        action="store_true",
        help="同时合并 assets/xget_config.json5 的 Xget 全平台加速规则（默认不启用）",
    )
    parser.add_argument(
        "--dns",
        action="store_true",
        help="额外生成含可信 DNS 解析 IP 的第二份配置（基础配置始终生成；默认不生成第二份）",
    )
    parser.add_argument(
        "--probe",
        action="store_true",
        help="实测改写 SNI 的规则，为证书与真实域名不匹配的条目补 verifyHost（需干净网络，CI 使用）",
    )
    args = parser.parse_args()
    level = logging.DEBUG if args.debug else logging.INFO

    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] File %(filename)s, line %(lineno)s, in %(module)s.%(funcName)s\n\t%(message)s",
    )

    # 读取 Excluded domains (Domains that should not be proxied now)
    with open(excluded_domains_path, encoding="utf-8") as f:
        excluded_domains: list[str] = load(f)
    logger.info(f"Finish loading excluded_domains from {excluded_domains_path}")

    official_failure: str | None = None
    try:
        # 获取 Dev-Sidecar 官方远程配置（GitHub 源，走内置镜像）
        official = GithubConfig(OFFICIAL_CONFIG_PATH, "Official")
    except RuntimeError as e:
        official_failure = str(e)
        logger.error(e)
        # 回退必须"可见"：打 CI 注解，并写进产物的 updateLog（见下方），避免再次静默腐烂
        print(f"::error::官方配置拉取失败，已回退到上一次产物（官方源：{OFFICIAL_CONFIG_PATH}）")
        logger.warning(
            "Failed to get official config, assume it has not changed and fallback to only update my last result."
        )
        try:
            official = RemoteConfig(
                "https://cute-omega.github.io/other-assets/ds-config.json",
                "Fallback Last Result",
            )
        except RuntimeError as e:
            logger.error(e)
            logger.warning(
                "Failed to get fallback config, assume it has not changed and fallback to local file."
            )
            official = LocalConfig(final_config_path, "Local Last Result")

    # 获取 Sheas Cealer 配置，默认为空列表
    sheas_cealer = SheasCealerConfig(
        "SpaceTimee/Cealing-Host/raw/main/Cealing-Host.json", "Sheas Cealer"
    )

    # 读取 8odream 配置
    _8odream = GithubConfig(
        "8odream/Devsidecar-8odream-config/raw/main/config.json", "8odream"
    )

    # 读取 手动配置
    manual = LocalConfig(manual_path, "Manual")
    # 配置版本应是“GMT+8的开始编辑时间，固定位数为年月日+时分”（年四位，月份两位，日期两位，小时两位，分钟两位），并且是JSON意义上的number类型
    config_version = int(
        datetime.now(tz=timezone(timedelta(hours=8))).strftime("%Y%m%d%H%M")
    )
    manual.config["app"]["metaInfo"]["version"] = config_version
    if official_failure is not None:
        # manual 优先级最高，这里的 updateLog 会出现在最终产物里（用户在界面上能看到）
        manual.config["app"]["metaInfo"]["updateLog"] = (
            f"⚠ 官方配置拉取失败，本次沿用上一次产物；请检查官方源：{OFFICIAL_CONFIG_PATH}"
        )

    # 可选：Xget 全平台加速规则（独立文件，默认不启用）
    xget = LocalConfig(xget_config_path, "Xget") if args.xget else None

    # ECH 预设 IP 的权威层：manual 最高，其次是官方配置；官方拉取失败时用回退产物。
    # 回退产物本身也是上一次的完整配置，用它做 ECH 预设的基准不会比“完全不校验”更差。
    ech_authority = manual.config + official.config

    # ECH 域名必须用权威层（manual + 官方）里的预设 IP：上游（Sheas 等）的旧 IP 在
    # dev-sidecar 的匹配顺序里优先级更高（精确键 / *.domain 快速匹配），会把权威 IP 盖住。
    # 例：Sheas 把 x.com 指向 Fastly 151.101.2.146，导致 ECH 握手打到不支持的边缘。
    adjusted = reconcile_ech_preset_ips(sheas_cealer.config, ech_authority)
    adjusted += reconcile_ech_preset_ips(_8odream.config, ech_authority)
    if xget is not None:
        adjusted += reconcile_ech_preset_ips(xget.config, ech_authority)
    if adjusted:
        logger.info(
            f"ECH 预设 IP 对齐权威配置：调整 {adjusted} 个上游 preSetIpList 键"
        )

    # 合并配置
    final_config = (
        manual.config + sheas_cealer.config + _8odream.config + official.config
    )

    # 可选：并入 Xget 全平台加速规则（独立文件，默认不启用）
    if xget is not None:
        final_config = final_config + xget.config

    # 排除域名最后处理，确保对全部来源生效
    final_config = final_config - excluded_domains
    logger.info("Finish merging all configs and clearing excluded domain rules")

    def assert_no_ech_conflicts(config: ExtendedDict, label: str):
        """ECH 域名最终生效的 IP 必须与权威配置一致，否则拒绝产出。

        官方配置拉取失败时只对齐、不硬失败：此时权威层是回退产物，无法证明它本身正确。
        """
        if official_failure is not None:
            return
        conflicts = find_ech_preset_ip_conflicts(config, ech_authority)
        for pattern, host, final_key, official_key in conflicts:
            logger.error(
                f"{label}：ECH 域名 {pattern}（{host}）的预设 IP 未与权威层对齐，"
                f"最终生效键 {final_key!r}，权威键 {official_key!r}"
            )
        if conflicts:
            print(
                f"::error::{label} 有 {len(conflicts)} 个 ECH 域名的预设 IP "
                f"与权威层不一致，已阻止产出"
            )
            raise SystemExit(1)

    assert_no_ech_conflicts(final_config, "标准版")

    # 刷新共享 ECH 配置。Cloudflare 会轮换它，官方配置里的值只是快照；
    # 查询失败时保留原值，不阻断构建。Android 内核在 ECH 被拒时还会再刷新一次。
    _refresh_shared_ech(final_config)

    # 可选：实测改写 SNI 的规则，补 verifyHost（#745 起 sni 不再隐式关闭证书校验）。
    # 只在干净网络下可信；失败条目保持原样，不写入未经证实的结果。
    if args.probe:
        probed, added, ok, failed = asyncio.run(
            probe_and_fill_verify_host(final_config)
        )
        logger.info(
            f"verifyHost 探测完成：探测 {probed} 条，补写 {added} 条，"
            f"无需补写 {ok} 条，未能确认 {failed} 条"
        )

    # 保存 Dev-Sidecar 配置（save() 内部会调用 sort_json_object 排序）
    MemoryConfig("Memory", "Final Sorted", final_config).save(final_config_path)

    # 第二份产物：额外并入可信 DNS 解析出的 IP。默认不生成，需显式传 --dns。
    # 之所以默认关闭：被墙域名在受污染的网络上会被解析到随机假 IP，
    # 只有无污染环境（如 GitHub Actions）才应生成这份产物。
    if not args.dns:
        logger.info("Trusted-DNS resolution disabled; only the standard config was written")
        return

    dns_config = deepcopy(final_config)
    # 两份配置必须有不同的 metaInfo.id，否则 dev-sidecar 会当成同一个配置互相覆盖
    dns_config["app"]["metaInfo"]["id"] = dns_config_id
    try:
        total, added = asyncio.run(
            resolve_pre_set_ip_list(dns_config, TRUSTED_DNS_SERVERS)
        )
        logger.info(
            f"Finish resolving {total} domains via trusted DNS, "
            f"added {added} entries to preSetIpList"
        )
    except Exception as e:
        # DNS 整体不可用时不中断构建：第二份产物退化为与第一份相同的内容
        logger.warning(f"Trusted-DNS resolution failed, DNS variant falls back: {e}")

    assert_no_ech_conflicts(dns_config, "DNS 版")
    MemoryConfig("Memory", "Final Sorted (DNS)", dns_config).save(final_config_dns_path)


if __name__ == "__main__":
    main()
