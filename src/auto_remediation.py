import json
import time


class AutoRemediationEngine:

  def __init__(self, dry_run: bool = True):
    self.dry_run = dry_run

  @staticmethod
  def _with_latency(delay_s: float, payload: dict) -> dict:
    start = time.perf_counter()
    time.sleep(delay_s)
    payload["latency_ms"] = round((time.perf_counter() - start) * 1000, 2)
    return payload

  def revoke_secret(self, secret_type: str, snippet: str) -> dict:
    """Gọi API nhà cung cấp (AWS IAM / GitHub) để vô hiệu hóa khóa bị lộ."""
    # Mô phỏng độ trễ gọi REST API thực tế (120ms - 200ms)
    return self._with_latency(0.15, {
        "secret_type": secret_type,
        "snippet": snippet,
        "status": "REVOKED (Simulated)" if self.dry_run else "REVOKED",
    })

  def create_autopatch_pr(
      self, package_name: str, current_ver: str, safe_ver: str, cve_id: str
  ) -> dict:
    """Tạo Pull Request tự động nâng cấp thư viện dính lỗ hổng CVE từ OSV."""
    # Mô phỏng gọi GitHub REST API tạo branch, commit và mở PR
    return self._with_latency(0.45, {
        "title": f"[Sentinel Auto-Patch] Bump {package_name} to {safe_ver}",
        "cve": cve_id,
        "diff": f"- {package_name}=={current_ver}\n+ {package_name}=={safe_ver}",
    })


if __name__ == "__main__":
  remediator = AutoRemediationEngine(dry_run=True)
  print("=== TEST AUTO-REMEDIATION ENGINE ===")
  rev_res = remediator.revoke_secret("AWS Access Key ID", "AKIAI44QH8...MPLE")
  print("[+] Kết quả Auto-Revocation:", json.dumps(rev_res, indent=2))

  pr_res = remediator.create_autopatch_pr(
      "requests", "2.25.0", "2.32.0", "CVE-2023-32681"
  )
  print("[+] Kết quả Auto-Patching PR:", json.dumps(pr_res, indent=2))
