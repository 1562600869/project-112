#!/usr/bin/env python3
"""轻量级多线程端口扫描器"""

import socket
import sys
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed


def validate_input(args: str) -> tuple[str, int, int]:
    """解析并验证输入参数，返回 (ip, start_port, end_port)"""
    parts = args.strip().split()
    if len(parts) != 2:
        raise ValueError("格式错误，请使用: <IP> <起始端口-结束端口>  例如: 192.168.1.1 80-100")

    ip_str, port_range = parts

    # 验证 IP
    try:
        ipaddress.ip_address(ip_str)
    except ValueError:
        raise ValueError(f"无效的IP地址: {ip_str}")

    # 解析端口范围
    if "-" not in port_range:
        raise ValueError("端口范围格式错误，请使用: 起始端口-结束端口  例如: 80-100")

    try:
        start, end = port_range.split("-", 1)
        start_port, end_port = int(start), int(end)
    except ValueError:
        raise ValueError("端口必须是数字")

    if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
        raise ValueError("端口范围必须在 1-65535 之间")
    if start_port > end_port:
        raise ValueError(f"起始端口 {start_port} 不能大于结束端口 {end_port}")

    return ip_str, start_port, end_port


def scan_port(ip: str, port: int, timeout: float = 1.0) -> dict | None:
    """扫描单个端口，返回结果字典或 None（端口关闭）"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            if result == 0:
                try:
                    service = socket.getservbyport(port, "tcp")
                except OSError:
                    service = "unknown"
                return {"port": port, "state": "open", "service": service}
    except PermissionError:
        return {"port": port, "state": "error", "service": "权限不足"}
    except socket.timeout:
        return None
    except OSError:
        return None
    return None


def print_table(results: list[dict]) -> None:
    """以表格形式输出扫描结果"""
    if not results:
        print("\n未发现开放端口。")
        return

    results.sort(key=lambda r: r["port"])

    header = f"{'端口':<10}{'状态':<10}{'服务':<20}"
    sep = "-" * 40
    print(f"\n{sep}")
    print(header)
    print(sep)
    for r in results:
        print(f"{r['port']:<10}{r['state']:<10}{r['service']:<20}")
    print(sep)
    print(f"共发现 {len(results)} 个开放端口")


def main() -> None:
    if len(sys.argv) < 2:
        # 交互模式
        raw = input("请输入目标IP和端口范围 (例如 192.168.1.1 80-100): ")
    else:
        raw = " ".join(sys.argv[1:])

    try:
        ip, start_port, end_port = validate_input(raw)
    except ValueError as e:
        print(f"错误: {e}")
        sys.exit(1)

    total = end_port - start_port + 1
    print(f"正在扫描 {ip} 的端口 {start_port}-{end_port} (共 {total} 个端口)...")

    # 检查目标主机是否可达
    try:
        socket.setdefaulttimeout(2)
        socket.getaddrinfo(ip, None)
    except socket.gaierror:
        print(f"错误: 无法解析主机 {ip}")
        sys.exit(1)

    results = []
    max_workers = min(total, 100)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(scan_port, ip, port): port
            for port in range(start_port, end_port + 1)
        }
        for future in as_completed(futures):
            port = futures[future]
            try:
                result = future.result()
                if result:
                    results.append(result)
                    print(f"  [+] 端口 {result['port']} 开放 ({result['service']})")
            except Exception as e:
                print(f"  [!] 端口 {port} 扫描出错: {e}")

    print_table(results)


if __name__ == "__main__":
    main()
