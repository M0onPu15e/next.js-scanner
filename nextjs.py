import requests
import argparse
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

# 尝试导入 colorama（彩色输出），如果没有安装则不使用颜色
try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    GREEN = Fore.GREEN
    RED = Fore.RED
    YELLOW = Fore.YELLOW
    CYAN = Fore.CYAN
    RESET = Style.RESET_ALL
    BOLD = Style.BRIGHT
except ImportError:
    GREEN = RED = YELLOW = CYAN = RESET = BOLD = ""

# 中文 Banner
BANNER = f"""{CYAN}{BOLD}
   _______    ________    ___  ____ ___  ____  __ __ _____  _______  ___ 
  / ____/ |  / / ____/   |__ \\/ __ \\__ \\/ __ \\/ // // ___/ / ____/ |/ / |
 / /    | | / / __/________/ / / / /_/ / /_/ / // // /_   / /    |   /  |
/ /___  | |/ / /__/_____/ __/ /_/ / __/ __  /__  __/__ \\ / /___ /   |   |
\\____/  |___/_____/    /____\\____/____/_/ /_/ /_/ /____/ \\____//_/|_|   |
                                                                        
      >> React Server Components (RSC) 暴露面检测工具 <<
      >> 目标漏洞: CVE-2025-55182（RSC 服务端解析暴露） <<
{RESET}"""

def get_args():
    parser = argparse.ArgumentParser(description="扫描目标是否暴露 CVE-2025-55182（React RSC Surface Exposure）。")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-u", "--url", help="单个目标 URL (例如 http://localhost:3000)")
    group.add_argument("-l", "--list", help="包含目标 URL 列表的文件")

    parser.add_argument("-o", "--output", help="将扫描结果保存到文件")
    parser.add_argument("-t", "--threads", type=int, default=10, help="列表扫描线程数")
    parser.add_argument("--timeout", type=int, default=8, help="请求超时时间（秒）")
    parser.add_argument("--verbose", action="store_true", help="显示详细调试与响应头信息")

    return parser.parse_args()

def normalize_url(url):
    # 补全协议
    if not url.startswith("http"):
        url = f"http://{url}"
    return url.rstrip("/")

def check_target(url, timeout, verbose):
    """
    向目标发送一个无害的 RSC（React Server Components）探测请求，
    通过响应行为判断是否暴露 RSC 服务端解析面。
    """
    target = normalize_url(url)

    # RSC 请求必需的标头，会触发服务器进入 RSC 解析逻辑
    headers = {
        "User-Agent": "Mozilla/5.0 (Security-Audit; CVE-2025-55182-Scanner)",
        "Accept": "text/x-component",  # 请求返回 RSC 流
        "Content-Type": "text/plain;charset=UTF-8",
        "Next-Action": "non_existent_action_id",  # 触发服务器的 Action 解析器
        "RSC": "1"
    }

    # 无害 payload：空数组
    payload = "[]"

    try:
        if verbose:
            print(f"[*] 正在探测: {target} ...")

        # Server Actions 通常使用 POST
        res = requests.post(target, headers=headers, data=payload, timeout=timeout, allow_redirects=True)

        # ---------------------------
        #    响应行为判断逻辑
        # ---------------------------

        # 指标 1：服务器用 RSC 格式响应
        is_rsc_content = "text/x-component" in res.headers.get("Content-Type", "")

        # 指标 2：500 错误 + Next.js，表示解析器崩溃
        is_500_crash = res.status_code == 500

        result = {
            "url": target,
            "status": res.status_code,
            "rsc_exposed": False,
            "msg": "安全或不适用"
        }

        if is_rsc_content:
            result["rsc_exposed"] = True
            result["msg"] = f"{RED}[危险]{RESET} 服务器返回 RSC 内容 (text/x-component)，需要进一步验证补丁。"

        elif is_500_crash and "Next" in res.headers.get("X-Powered-By", ""):
            result["rsc_exposed"] = True
            result["msg"] = f"{YELLOW}[可疑]{RESET} 服务器在解析 RSC 请求时 500 崩溃，可能使用存在风险的解析器。"

        elif res.status_code == 404:
            result["msg"] = f"{GREEN}[安全]{RESET} 404 未找到端点，目标无 RSC 入口。"

        else:
            result["msg"] = f"{GREEN}[安全]{RESET} HTTP {res.status_code} 未检测到 RSC 特征。"

        return result

    except requests.exceptions.RequestException as e:
        return {
            "url": target,
            "status": "ERR",
            "rsc_exposed": False,
            "msg": f"{CYAN}[错误]{RESET} 无法连接目标: {str(e)}"
        }

def main():
    print(BANNER)
    args = get_args()

    targets = []
    if args.url:
        targets.append(args.url)
    elif args.list:
        try:
            with open(args.list, "r") as f:
                targets = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            print(f"{RED}[错误] 找不到文件: {args.list}{RESET}")
            sys.exit(1)

    print(f"[*] 已加载 {len(targets)} 个目标，开始扫描...\n")

    results = []

    # 多线程扫描
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = [executor.submit(check_target, t, args.timeout, args.verbose) for t in targets]

        for future in futures:
            res = future.result()
            results.append(res)

            print(f"目标: {res['url']:<30} | 状态: {res['status']:<4} | {res['msg']}")

    # 保存到文件
    if args.output:
        with open(args.output, "w") as f:
            for r in results:
                clean_msg = r['msg'].replace(RED, "").replace(GREEN, "").replace(YELLOW, "").replace(CYAN, "").replace(RESET, "")
                f.write(f"{r['url']}, {r['status']}, {clean_msg}\n")
        print(f"\n{BOLD}[*] 扫描结果已保存到: {args.output}{RESET}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{RED}[中断] 扫描已被用户终止。{RESET}")
        sys.exit(0)
