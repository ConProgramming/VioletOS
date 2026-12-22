"""Build the IPv4, DHCP, DNS and TCP portions of lwIP for the handset."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess


def android_target(common):
    """The NDK target whose libc headers these sources compile against, for the
    architecture `common` builds (AArch32 unless it says aarch64)."""
    if "--target=aarch64-none-elf" in map(str, common):
        return "--target=aarch64-linux-android21"
    return "--target=armv7a-linux-androideabi21"

def objects(repo, out, common):
    root = repo / "build/sel4/lwip-STABLE-2_2_1_RELEASE/src"
    port = Path(__file__).with_name("ip")
    dest = out / "lwip"
    dest.mkdir(exist_ok=True)
    flag_strs = set(map(str, common))
    fogona_wide = "-DVIOLET_FOGONA_WIDE_SOCKETS" in flag_strs
    fogona = fogona_wide or out.name.startswith("fogona") or "-DFOGONA_CELL_IPV6" in flag_strs or "-DVIOLET_CELL_IPV6" in flag_strs
    native_vpn = fogona_wide and "--target=aarch64-none-elf" in flag_strs
    flags = [*common, android_target(common), "-I", port, "-I", root / "include", "-I", root]
    if fogona and "-DFOGONA_CELL_IPV6" not in flag_strs:
        flags.append("-DFOGONA_CELL_IPV6")
    if native_vpn:
        flags.append("-DVIOLET_NATIVE_VPN")
    if "--target=aarch64-none-elf" in flag_strs and not any(str(f).startswith("-DMEM_ALIGNMENT=") for f in flags):
        flags.append("-DMEM_ALIGNMENT=8")
    files = sources(root, port, ipv6=fogona, native_vpn=native_vpn)
    deps = [
        Path(__file__),
        port / "arch/cc.h",
        port / "lwipopts.h",
        port / "cell_netif.h",
        port / "clat464.h",
        port / "vpn_netif.h",
    ]
    def compile(src):
        obj = dest / (src.stem + ".o")
        if not obj.is_file() or obj.stat().st_mtime_ns < max(p.stat().st_mtime_ns for p in [src, *deps]):
            subprocess.run([*flags, "-c", src, "-o", obj], check=True)
        return obj
    with ThreadPoolExecutor(6) as pool:
        return list(pool.map(compile, files))


def sources(root, port, ipv6=False, native_vpn=False):
    names = """
        core/init core/def core/inet_chksum core/ip core/mem core/memp
        core/netif core/pbuf core/sys core/tcp core/tcp_in core/tcp_out core/timeouts core/udp
        core/ipv4/acd core/ipv4/dhcp core/ipv4/etharp core/ipv4/icmp core/ipv4/ip4 core/ipv4/ip4_addr
        netif/ethernet""".split()
    if ipv6:
        names += """
            core/ipv6/icmp6 core/ipv6/ip6 core/ipv6/ip6_addr
            core/ipv6/ip6_frag core/ipv6/inet6 core/ipv6/nd6""".split()
    return [root / (name + ".c") for name in names] + [
        port / "dns_ext.c",
        port / "client.c",
        port / "sockets.c",
        port / "cell_netif.c",
        port / "clat464.c",
    ] + ([port / "vpn_netif.c"] if native_vpn else [])
