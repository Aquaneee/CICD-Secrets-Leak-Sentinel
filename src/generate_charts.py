import matplotlib.pyplot as plt
import numpy as np

plt.rcParams["font.family"] = "DejaVu Sans"
plt.rcParams["axes.unicode_minus"] = False
plt.rcParams["figure.dpi"] = 150


def plot_benchmark_latency_comparison():
  """Hình 1: So sánh độ trễ và thông lượng từ CSV cũ vs ảnh CSV mới."""
  labels = ["Bản cũ\n(benchmark_10k.py)", "Bản tối ưu\n(Ảnh CSV mới)"]
  total_times = [0.2310, 0.1476]
  latencies = [0.0231, 0.0148]
  throughputs = [10000 / t for t in total_times]
  colors = ["#6c757d", "#1f77b4"]

  fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.8, 4.4))

  bars1 = ax1.bar(
      labels, latencies, color=colors, width=0.48, edgecolor="black", linewidth=0.6
  )
  ax1.set_title(
      "Độ trễ trung bình mỗi mẫu (thấp hơn là tốt hơn)",
      fontsize=10.5,
      fontweight="bold",
  )
  ax1.set_ylabel("Thời gian (ms / mẫu)")
  ax1.set_ylim(0, 0.030)
  ax1.tick_params(axis="x", labelsize=9.2)
  ax1.grid(axis="y", linestyle="--", alpha=0.45)
  for bar, val, t_s in zip(bars1, latencies, total_times):
    ax1.text(
        bar.get_x() + bar.get_width() / 2,
        val + 0.0008,
        f"{val:.4f} ms\n(tổng: {t_s:.4f} s)",
        ha="center",
        va="bottom",
        fontsize=8.8,
        fontweight="bold",
    )

  bars2 = ax2.bar(
      labels,
      [t / 1000 for t in throughputs],
      color=colors,
      width=0.48,
      edgecolor="black",
      linewidth=0.6,
  )
  ax2.set_title(
      "Thông lượng xử lý (cao hơn là tốt hơn)", fontsize=10.5, fontweight="bold"
  )
  ax2.set_ylabel("Nghìn mẫu / giây")
  ax2.set_ylim(0, 86)
  ax2.tick_params(axis="x", labelsize=9.2)
  ax2.grid(axis="y", linestyle="--", alpha=0.45)
  for bar, val in zip(bars2, throughputs):
    ax2.text(
        bar.get_x() + bar.get_width() / 2,
        val / 1000 + 2.2,
        f"{round(val):,} mẫu/s",
        ha="center",
        va="bottom",
        fontsize=9,
        fontweight="bold",
    )

  fig.suptitle(
      "So sánh hiệu năng benchmark 10.000 mẫu (seed=42, θ = 3.5)",
      fontsize=12,
      fontweight="bold",
      y=1.02,
  )
  plt.tight_layout()
  plt.savefig("hinh_so_sanh_do_tre_benchmark.png", dpi=300, bbox_inches="tight")
  plt.close()


def plot_class_recall_breakdown():
  """Hình 2: Tỷ lệ phát hiện theo từng lớp mẫu Positive."""
  classes = [
      "aws_id\n(616)",
      "aws_sec\n(642)",
      "gh_token\n(601)",
      "jwt\n(616)",
      "rsa\n(617)",
      "generic_key\n(617)",
      "base64_aws*\n(giải mã thật)",
      "unicode_gh\n(676)",
  ]
  before_patch = [100.0, 623 / 642 * 100, 100.0, 100.0, 0.0, 100.0, 0.0, 100.0]
  after_patch = [100.0] * 8

  x = np.arange(len(classes))
  width = 0.37

  fig, ax = plt.subplots(figsize=(11.5, 5.0))
  b1 = ax.bar(
      x - width / 2,
      before_patch,
      width,
      label="scanner.py chưa vá (θ=3.5)",
      color="#c0392b",
      edgecolor="black",
      linewidth=0.5,
  )
  b2 = ax.bar(
      x + width / 2,
      after_patch,
      width,
      label="Kiểm chứng sau khi vá regex (θ=3.5)",
      color="#2e8b57",
      edgecolor="black",
      linewidth=0.5,
  )

  ax.set_ylabel("Tỷ lệ phát hiện / giải mã đúng (%)")
  ax.set_title(
      "Tỷ lệ phát hiện theo từng lớp mẫu Positive (5.000 mẫu, seed=42)",
      fontsize=12,
      fontweight="bold",
      pad=28,
  )
  ax.set_xticks(x)
  ax.set_xticklabels(classes, fontsize=8.8)
  ax.set_ylim(0, 114)
  ax.grid(axis="y", linestyle="--", alpha=0.45)
  ax.legend(
      loc="lower center",
      bbox_to_anchor=(0.5, 1.01),
      ncol=2,
      frameon=True,
      fontsize=9,
  )

  for bars in (b1, b2):
    for bar in bars:
      h = bar.get_height()
      ax.text(
          bar.get_x() + bar.get_width() / 2,
          h + 1.6,
          f"{h:.1f}%",
          ha="center",
          va="bottom",
          fontsize=7.6,
      )

  fig.text(
      0.01,
      -0.03,
      "*Lưu ý: Ở bản chưa vá, lớp base64_aws giải mã thật 0/615 (dòng vẫn bị"
      " bắt tình cờ qua từ khóa 'Secret:' của Generic ở θ=3.5).",
      fontsize=8,
      style="italic",
      color="#444444",
  )
  plt.tight_layout()
  plt.savefig("hinh_ty_le_phat_hien_theo_lop.png", dpi=300, bbox_inches="tight")
  plt.close()


def plot_threshold_sensitivity():
  """Hình 3: Độ nhạy ngưỡng Entropy (3.5 vs 4.2) trên scanner.py chưa vá."""
  metrics = ["Accuracy", "Precision", "Recall", "F1-Score"]
  t35 = [93.64, 100.00, 87.28, 93.21]
  t42 = [92.98, 100.00, 85.96, 92.45]

  x = np.arange(len(metrics))
  width = 0.38

  fig, (ax1, ax2) = plt.subplots(
      1, 2, figsize=(11.8, 4.5), gridspec_kw={"width_ratios": [1.4, 1]}
  )

  b1 = ax1.bar(
      x - width / 2,
      t35,
      width,
      label="θ = 3.5 (Ảnh CSV mới)",
      color="#1f77b4",
      edgecolor="black",
      linewidth=0.5,
  )
  b2 = ax1.bar(
      x + width / 2,
      t42,
      width,
      label="θ = 4.2 (mặc định scanner.py)",
      color="#ff7f0e",
      edgecolor="black",
      linewidth=0.5,
  )
  ax1.set_title("Chỉ số phân loại (%)", fontsize=11, fontweight="bold")
  ax1.set_xticks(x)
  ax1.set_xticklabels(metrics)
  ax1.set_ylim(80, 106)
  ax1.set_ylabel("Tỷ lệ (%)")
  ax1.grid(axis="y", linestyle="--", alpha=0.45)
  ax1.legend(loc="lower left", fontsize=8.5)
  for bars, dx in ((b1, -0.02), (b2, 0.02)):
    for bar in bars:
      h = bar.get_height()
      ax1.text(
          bar.get_x() + bar.get_width() / 2 + dx,
          h + 0.5,
          f"{h:.2f}%",
          ha="center",
          va="bottom",
          fontsize=7.2,
      )

  configs = ["θ = 3.5\n(636 FN)", "θ = 4.2\n(702 FN)"]
  rsa_fn = [617, 617]
  aws_fn = [19, 19]
  b64_fn = [0, 66]
  ax2.bar(configs, rsa_fn, width=0.48, label="rsa (617)", color="#8c1d18")
  ax2.bar(
      configs,
      aws_fn,
      width=0.48,
      bottom=rsa_fn,
      label="aws_sec (19)",
      color="#e67e22",
  )
  ax2.bar(
      configs,
      b64_fn,
      width=0.48,
      bottom=np.array(rsa_fn) + np.array(aws_fn),
      label="base64_aws (0 → 66)",
      color="#f1c40f",
  )
  ax2.set_title("Cấu phần False Negative (FN)", fontsize=11, fontweight="bold")
  ax2.set_ylabel("Số lượng mẫu bỏ sót")
  ax2.set_ylim(0, 840)
  ax2.grid(axis="y", linestyle="--", alpha=0.45)
  ax2.legend(loc="upper left", fontsize=8, frameon=True)
  for i, total in enumerate([636, 702]):
    ax2.text(
        i, total + 16, f"{total} FN", ha="center", va="bottom", fontsize=9, fontweight="bold"
    )

  fig.suptitle(
      "Ảnh hưởng của ngưỡng Entropy trên scanner.py chưa vá (10.000 mẫu)",
      fontsize=12.2,
      fontweight="bold",
      y=1.02,
  )
  plt.tight_layout()
  plt.savefig("hinh_do_nhay_nguong_entropy.png", dpi=300, bbox_inches="tight")
  plt.close()


def plot_patch_verification():
  """Hình 4: Kiểm chứng bản vá 3 lỗi regex đề xuất trong bộ nhớ."""
  configs = [
      "Chưa vá\nθ=3.5, g(0)\n(Ảnh CSV)",
      "Chưa vá\nθ=4.2, g(0)",
      "Đã vá regex\nθ=3.5, g(1)",
      "Đã vá regex\nθ=4.2, g(1)",
      "Đã vá regex\nθ=4.2, g(0)",
  ]
  fn_vals = [636, 702, 0, 4, 0]
  b64_decoded = [0, 0, 615, 615, 615]

  fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.5))

  bars_fn = ax1.bar(
      configs,
      fn_vals,
      color=["#c0392b", "#a93226", "#2e8b57", "#d4ac0d", "#2e8b57"],
      width=0.56,
      edgecolor="black",
      linewidth=0.5,
  )
  ax1.set_title("Số mẫu bỏ sót (False Negative)", fontsize=11, fontweight="bold")
  ax1.set_ylabel("Số lượng FN (trên 5.000 Positive)")
  ax1.set_ylim(0, 820)
  ax1.tick_params(axis="x", labelsize=8.3)
  ax1.grid(axis="y", linestyle="--", alpha=0.45)
  for bar, val in zip(bars_fn, fn_vals):
    ax1.text(
        bar.get_x() + bar.get_width() / 2,
        val + 16,
        str(val),
        ha="center",
        va="bottom",
        fontsize=9,
        fontweight="bold",
    )

  bars_b64 = ax2.bar(
      configs,
      b64_decoded,
      color=["#7f8c8d", "#7f8c8d", "#1f77b4", "#1f77b4", "#1f77b4"],
      width=0.56,
      edgecolor="black",
      linewidth=0.5,
  )
  ax2.set_title("Số mẫu base64_aws giải mã thật", fontsize=11, fontweight="bold")
  ax2.set_ylabel("Số mẫu giải mã thành công (/615)")
  ax2.set_ylim(0, 725)
  ax2.tick_params(axis="x", labelsize=8.3)
  ax2.grid(axis="y", linestyle="--", alpha=0.45)
  for bar, val in zip(bars_b64, b64_decoded):
    ax2.text(
        bar.get_x() + bar.get_width() / 2,
        val + 14,
        f"{val}/615",
        ha="center",
        va="bottom",
        fontsize=8.5,
        fontweight="bold",
    )

  fig.suptitle(
      "Kiểm chứng bản vá 3 lỗi regex đề xuất trong bộ nhớ (seed=42)",
      fontsize=12.2,
      fontweight="bold",
      y=1.02,
  )
  plt.tight_layout()
  plt.savefig("hinh_kiem_chung_ban_va_regex.png", dpi=300, bbox_inches="tight")
  plt.close()


if __name__ == "__main__":
  plot_benchmark_latency_comparison()
  plot_class_recall_breakdown()
  plot_threshold_sensitivity()
  plot_patch_verification()
  print("[+] Đã xuất thành công 4 ảnh PNG biểu đồ.")