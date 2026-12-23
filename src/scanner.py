import base64
import math
import os
import re
import time


def calculate_shannon_entropy(data: str) -> float:
  """Tính độ hỗn loạn Shannon: H(X) = - sum(p(x) * log2(p(x)))"""
  if not data:
    return 0.0
  length = len(data)
  char_counts = {}
  for char in data:
    char_counts[char] = char_counts.get(char, 0) + 1

  entropy = 0.0
  for count in char_counts.values():
    p = count / length
    entropy -= p * math.log2(p)
  return entropy


SECRET_PATTERNS = {
    "AWS Access Key ID": r"\b(AKIA[0-9A-Z]{16})\b",
    # Sửa lỗi 1: Thay \b bằng lookaround để giữ trọn '+' và '/' ở đầu/cuối khóa
    "AWS Secret Access Key": (
        r"(?<![0-9a-zA-Z/+])([0-9a-zA-Z/+]{40})(?![0-9a-zA-Z/+])"
    ),
    "GitHub Token": r"\b(ghp_[a-zA-Z0-9]{36})\b",
    "JWT Token": (
        r"\b(eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)\b"
    ),
    # Sửa lỗi 2: Cho phép tiền tố tùy chọn + khoảng trắng trước "PRIVATE KEY"
    "RSA Private Key": (
        r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH) )?PRIVATE KEY-----"
    ),
    "Generic High-Entropy Key": (
        r"(?i)(?:key|api|token|secret|password|auth)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{16,})['\"]?"
    ),
}

COMPILED_PATTERNS = {k: re.compile(v) for k, v in SECRET_PATTERNS.items()}
# Sửa lỗi 3: Lookaround giữ lại dấu padding '=' / '==' của chuỗi Base64
B64_PATTERN = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])"
)
HEX_PATTERN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")


def decode_evasions(text: str) -> list:
  """Giải mã các chuỗi bị che giấu bằng Base64, Hex, hoặc Unicode Escape."""
  decoded_results = []

  # 1. Base64 Decoding
  for match in B64_PATTERN.findall(text):
    try:
      decoded_bytes = base64.b64decode(match, validate=True)
      decoded_str = decoded_bytes.decode("utf-8", errors="ignore")
      if len(decoded_str) > 8:
        decoded_results.append((decoded_str, "Base64"))
    except Exception:
      pass

  # 2. Unicode Escape Decoding
  if "\\u" in text:
    try:
      decoded_str = text.encode("utf-8").decode("unicode-escape")
      if decoded_str != text:
        decoded_results.append((decoded_str, "Unicode Escape"))
    except Exception:
      pass

  # 3. Hex Decoding
  for match in HEX_PATTERN.findall(text):
    try:
      clean_hex = match.replace("\\x", "")
      decoded_str = bytes.fromhex(clean_hex).decode("utf-8", errors="ignore")
      decoded_results.append((decoded_str, "Hex Encoded"))
    except Exception:
      pass

  return decoded_results


class SecretSentinel:

  def __init__(
      self, entropy_threshold: float = 3.5, aws_sec_min_entropy: float = 4.2
  ):
    self.entropy_threshold = entropy_threshold
    self.aws_sec_min_entropy = aws_sec_min_entropy

  def _scan_line(
      self, text: str, source_name: str, line_num: int, evasion: str
  ) -> list:
    findings = []
    for secret_type, pattern in COMPILED_PATTERNS.items():
      for match in pattern.finditer(text):
        # Sửa lỗi 4: Lấy group(1) (giá trị khóa thuần) thay vì cả tên biến/dấu nháy
        candidate = match.group(1) if match.lastindex else match.group(0)
        entropy = calculate_shannon_entropy(candidate)
        if (
            secret_type == "Generic High-Entropy Key"
            and entropy < self.entropy_threshold
        ):
          continue
        # Chống báo giả Git SHA-1 (40 ký tự hex luôn có H <= log2(16) = 4.0)
        if (
            secret_type == "AWS Secret Access Key"
            and entropy < self.aws_sec_min_entropy
        ):
          continue
        snippet = (
            candidate[:10] + "..." + candidate[-4:]
            if len(candidate) > 14
            else candidate
        )
        findings.append({
            "file": source_name,
            "line": line_num,
            "type": secret_type,
            "secret_snippet": snippet,
            "entropy": round(entropy, 2),
            "evasion": evasion,
        })
    return findings

  def scan_content(self, content: str, source_name: str = "memory") -> list:
    findings = []
    for line_num, line in enumerate(content.splitlines(), 1):
      findings.extend(self._scan_line(line, source_name, line_num, "None"))
      for decoded_text, evasion_type in decode_evasions(line):
        findings.extend(
            self._scan_line(decoded_text, source_name, line_num, evasion_type)
        )
    return findings

  def scan_directory(
      self, target_dir: str, ignore_dirs: list = None
  ) -> tuple[list, dict]:
    if ignore_dirs is None:
      ignore_dirs = [".git", "__pycache__", "node_modules", ".venv", "results"]

    all_findings = []
    total_files = 0
    total_bytes = 0
    start_time = time.perf_counter()

    for root, dirs, files in os.walk(target_dir):
      dirs[:] = [d for d in dirs if d not in ignore_dirs]
      for file in files:
        file_path = os.path.join(root, file)
        try:
          total_bytes += os.path.getsize(file_path)
          total_files += 1
          with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            findings = self.scan_content(f.read(), source_name=file_path)
            all_findings.extend(findings)
        except Exception:
          pass

    elapsed_time = time.perf_counter() - start_time
    throughput_mb = (
        (total_bytes / (1024 * 1024)) / elapsed_time if elapsed_time > 0 else 0.0
    )

    metrics = {
        "total_files": total_files,
        "total_bytes": total_bytes,
        "elapsed_time_sec": round(elapsed_time, 4),
        "throughput_mb_s": round(throughput_mb, 2),
        "total_secrets_found": len(all_findings),
    }
    return all_findings, metrics


if __name__ == "__main__":
  import sys

  target = sys.argv[1] if len(sys.argv) > 1 else "./tests/test_workspace"
  sentinel = SecretSentinel(entropy_threshold=3.5)
  findings, metrics = sentinel.scan_directory(target)

  print(f"[*] Quét hoàn tất thư mục: {target}")
  print(
      f"[*] Tổng số file: {metrics['total_files']} | Dung lượng:"
      f" {metrics['total_bytes']} bytes | Thời gian:"
      f" {metrics['elapsed_time_sec']}s"
  )

  if findings:
    print(f"\n[!] CẢNH BÁO: Phát hiện {len(findings)} rò rỉ bí mật!")
    for item in findings:
      print(
          f"  - {item['file']}:{item['line']} | {item['type']} |"
          f" {item['secret_snippet']} (Entropy: {item['entropy']}, Evasion:"
          f" {item['evasion']})"
      )
    sys.exit(1)
  else:
    print("\n[+] SẠCH: Không phát hiện rò rỉ secret.")
    sys.exit(0)