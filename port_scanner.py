#!/usr/bin/env python3
"""轻量级端口扫描器 - 多线程并发扫描开放端口"""

import socket
import sys
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed


def validate_ip(ip_str):
    """验证IP地址是否有效"""
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


def parse_port_range(port_str):
    """解析端口范围，支持 '80-100' 或 '80' 格式"""
    try:
        if '-' in port_str:
            start, end = port_str.split('-', 1)
            start, end = int(start), int(end)
            if not (0 <= start <= 65535 and 0 <= end <= 65535):
                raise ValueError
            if start > end:
                raise ValueError
            return list(range(start, end + 1))
        else:
            port = int(port_str)
            if not (0 <= port <= 65535):
                raise ValueError
            return [port]
    except ValueError:
        return None


def get_service_name(port, proto="tcp"):
    """获取端口对应的服务名"""
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        # 常见端口映射兜底
        common = {
            21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
            53: "dns", 80: "http", 110: "pop3", 143: "imap",
            443: "https", 993: "imaps", 995: "pop3s",
            3306: "mysql", 5432: "postgresql", 6379: "redis",
            8080: "http-alt", 8443: "https-alt", 27017: "mongodb",
        }
        return common.get(port, "unknown")


def print_table(headers, rows):
    """纯内置实现的对齐表格打印"""
    all_rows = [headers] + rows
    widths = [max(len(str(c)) for c in col) for col in zip(*all_rows)]
    fmt = " | ".join(f"{{:<{w}}}" for w in widths)
    sep = "-+-".join("-" * w for w in widths)
    print(fmt.format(*headers))
    print(sep)
    for row in rows:
        print(fmt.format(*row))


def scan_port(ip, port, timeout=1.0):
    """扫描单个端口，返回 (port, is_open, service, error)"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            if result == 0:
                service = get_service_name(port)
                return (port, True, service, None)
            return (port, False, None, None)
    except socket.timeout:
        return (port, False, None, "timeout")
    except PermissionError:
        return (port, False, None, "permission denied")
    except OSError as e:
        return (port, False, None, str(e))


def scan(target_ip, ports, max_workers=50, timeout=1.0):
    """多线程并发扫描"""
    open_ports = []
    errors = []

    with ThreadPoolExecutor(max_workers=min(max_workers, len(ports))) as pool:
        futures = {
            pool.submit(scan_port, target_ip, port, timeout): port
            for port in ports
        }
        for future in as_completed(futures):
            port, is_open, service, error = future.result()
            if is_open:
                open_ports.append((port, service))
            elif error:
                errors.append((port, error))

    open_ports.sort(key=lambda x: x[0])
    return open_ports, errors


def main():
    if len(sys.argv) < 3:
        print("用法: python port_scanner.py <目标IP> <端口范围>")
        print('示例: python port_scanner.py 192.168.1.1 80-100')
        sys.exit(1)

    target_ip = sys.argv[1]
    port_range_str = sys.argv[2]

    # 验证IP
    if not validate_ip(target_ip):
        print(f"错误: 无效的IP地址 '{target_ip}'")
        sys.exit(1)

    # 解析端口范围
    ports = parse_port_range(port_range_str)
    if ports is None:
        print(f"错误: 无效的端口范围 '{port_range_str}'（示例: 80-100 或 80）")
        sys.exit(1)

    print(f"\n扫描目标: {target_ip}")
    print(f"端口范围: {port_range_str}（共 {len(ports)} 个端口）")
    print("-" * 50)

    open_ports, errors = scan(target_ip, ports)

    # 输出结果表格
    print_table(("端口", "状态", "服务"),
                [(port, "OPEN", svc) for port, svc in open_ports]
                if open_ports else [("-", "无开放端口", "-")])

    if errors:
        print(f"\n扫描异常（最多显示10条）:")
        print_table(("端口", "错误"),
                    [(port, err) for port, err in sorted(errors)[:10]])

    print(f"\n扫描完成: 发现 {len(open_ports)} 个开放端口")


if __name__ == "__main__":
    main()
