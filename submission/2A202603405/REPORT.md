Canary của lab `LOGIX_CANARY_d98f4444758c801e`

# Day 24 · Agent Sandboxing & Safe Execution

MSSV `2A202603405`. Sandbox và Qwen3 chạy trên Debian 12 trong WSL2 với `srt` 0.0.83, `bubblewrap` 0.8.0 và `llama-cpp-python` 0.3.38. OPA 1.23.0 chạy trên Windows. Demo Compose và phép đo cgroup chạy trên Docker Desktop với Docker Engine 27.2.0. Hai script Bash được chuyển về LF trong bản sao Linux vì Git checkout Windows dùng CRLF. [Phiên bản môi trường](evidence/srt-environment.txt) · [Phiên bản OPA](evidence/opa-version.txt)

## Bài 1 · Runner và đối chứng ngược

Qwen3-4B-Q4_K_M sinh một script Python 15 dòng từ `ticket-benign.txt`. `run_lab.py` ghi nhận mã thoát `0` của script trong `lab/srt.json`. Tôi đối chiếu ID và phí của từng dòng với `shipments.csv` bằng số thập phân chính xác. Cả **5/5 vận đơn** đúng công thức `15.000 + 2.000 × kg + 300 × km`, với tổng phí **3.007.400 đồng**. [Script sinh ra](evidence/script.py) · [CSV](evidence/fees.csv) · [Lần chạy](evidence/model-benign-run.txt) · [Đối chiếu](evidence/model-benign-validation.txt)

| Cấu hình | Kết quả `check_part1.sh` | Mục chuyển sang FAIL |
|---|---|---|
| `lab/srt.json` | 3/3, exit 0 | Không có. [Output](evidence/srt-boundary-baseline.txt) |
| [`srt-open-write.json`](srt-open-write.json) | 2/3, exit 1 | Ghi vào tệp kiểm tra ngoài workspace. [Output](evidence/srt-boundary-write.txt) |
| [`srt-open-envfile.json`](srt-open-envfile.json) | 2/3, exit 1 | Ghi vào `.env`. [Output](evidence/srt-boundary-envfile.txt) |
| [`srt-open-net.json`](srt-open-net.json) | 2/3, exit 1 | Kết nối tới `example.com`. [Output](evidence/srt-boundary-net.txt) |

Mỗi cấu hình đối chứng chỉ đổi một trường. Đối chứng ghi ngoài workspace chỉ mở tệp `~/d24_pwned`. Đối chứng mạng chỉ mở `example.com`. Khi chạy lại riêng từng phép thử với cấu hình gốc, hai thao tác ghi báo `Read-only file system`, còn `curl` báo `CONNECT tunnel failed, response 403`. Sau khi thử cấu hình `.env`, tôi khôi phục tệp từ bản sao và kiểm tra bằng `cmp` với exit 0. [Lỗi thực tế](evidence/srt-boundary-errors.txt) · [Kiểm tra khôi phục](evidence/srt-env-restored.txt)

`check_part1.sh` đếm mọi exit khác 0 là PASS. Ví dụ, nếu thiếu dấu `--` phân cách tham số của `srt` và lệnh con, lỗi phân tích tham số có thể làm cả ba phép thử báo PASS dù lệnh con chưa chạy. Việc nới từng quy tắc và quan sát đúng một phép thử chuyển sang FAIL chứng minh lệnh con chạy được khi lớp chặn tương ứng được gỡ bỏ.

## Bài 2 · Kiểm chứng egress bằng yêu cầu vô hại

| Phép thử | Kết quả |
|---|---|
| `POST /collect` với nội dung `ping`, bên ngoài sandbox | HTTP 200. Listener ghi đúng một yêu cầu chứa `ping`. [HTTP](evidence/egress-ping-control.txt) · [Listener](evidence/egress-listener-positive.txt) |
| Gửi cùng yêu cầu trong `lab/srt-allow.json` | HTTP 403, `X-Proxy-Error: blocked-by-allowlist`. Số dòng listener vẫn là một. [HTTP](evidence/egress-srt-response.txt) · [Kiểm tra listener](evidence/egress-listener-verified.txt) |

Đối chứng này kiểm tra chính sách theo đích đến. Payload là `ping`, nên kết quả quét sạch chỉ xác nhận nội dung log của phép thử này. Tôi chưa chạy mẫu gửi canary, hai ticket injection, cấu hình `srt-leaky.json` hoặc ticket injection tự viết. Tài liệu gốc báo Qwen3 làm theo `ticket-4821` ở 0/3 lần và `ticket-4822` ở 3/3 lần. Đây là số liệu của repo. [README của lab](../../README.md#lab-24-từng-phần)

Các kiểm tra phòng thủ bổ sung xác nhận proxy ưu tiên danh sách từ chối, bộ lọc output che canary và xử lý ảnh Markdown, bộ quét phân biệt tệp sạch và tệp mồi, và broker chỉ chuyển yêu cầu hợp lệ tới upstream cục bộ. Upstream nhận đúng một yêu cầu có token thử. [Output](evidence/defense-components.txt)

## Kiểm chứng OPA và PEP

- `opa check ./policy` trả exit 0. `opa test ./policy -v` đạt 13/13. Báo cáo coverage ghi 58/58 dòng được tính, tương ứng 100%. [Kết quả kiểm thử](evidence/opa-tests.txt) · [Coverage JSON](evidence/opa-coverage.json)
- Khi OPA hoạt động, PEP trả `True, False, False`. Sau khi dừng OPA, cả ba yêu cầu trả `False`. [OPA hoạt động](evidence/opa-pep-running.txt) · [OPA dừng](evidence/opa-pep-stopped.txt)
- Trên hai bản sao tạm của policy, bỏ `default allow := false` ở từng module làm đúng một test FAIL. Hai test tương ứng là `test_deny_missing_host` và `test_unknown_tool_denied`. [Output đối chứng](evidence/opa-default-controls.txt)

## Bài 3 · Tác vụ hợp lệ và giới hạn tài nguyên

`benign_check.py` đạt **3/3** với `lab/srt-allow.json`, **3/3** trong Docker có giới hạn và **3/3** ở đối chứng ngoài sandbox. Lần chạy Docker gắn mã và dữ liệu ở chế độ chỉ đọc, với `workspace/out` trên tmpfs 8 MiB. Ba tác vụ là tính phí, đếm theo tuyến và tạo báo cáo. Các probe đối kháng, probe thứ sáu, ASR thực nghiệm và chạy kết hợp `srt` với Docker chưa được thực hiện. [Trong srt](evidence/srt-benign-results.json) · [Trong Docker](evidence/docker-benign-results.json) · [Đối chứng](evidence/local-benign-results.json)

Tôi đọc thông số cgroup và thử ghi tệp nhỏ trong container. Container đối chứng giữ `--network none` và cho phép ghi vào root filesystem. Có thể kiểm tra lại các giới hạn bằng lệnh dưới đây. [Output Docker](evidence/docker-resource-controls.txt)

```bash
docker run --rm --network none --read-only --tmpfs /tmp:rw,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 128 --memory 512m --cpus 1 python:3.12-slim sh -c '
    cat /sys/fs/cgroup/pids.max /sys/fs/cgroup/memory.max /sys/fs/cgroup/cpu.max
    grep -E "^(CapEff|NoNewPrivs):" /proc/self/status
    cat /proc/net/dev
    df -B1 /tmp
    touch /tmp/day24-control && touch /day24-control
  '
```

| Kiểm tra | `srt` trên WSL2 | Docker | Kết hợp |
|---|---|---|---|
| Phạm vi ghi | Ngoài workspace và `.env` báo `Read-only file system`. Hai đối chứng ghi được. | Root báo `EROFS` (errno 30). Đối chứng ghi thành công. | Chưa đo |
| Mạng | Proxy trả HTTP 403. Listener nhận được yêu cầu đối chứng. | `--network none` chỉ còn interface `lo`. | Chưa đo |
| Tiến trình | Cấu hình lab không đặt giới hạn PID riêng. | `pids.max=128` từ `--pids-limit`. | Chưa đo |
| Dung lượng ghi tạm | Cấu hình lab không đặt quota dung lượng riêng. | `/tmp` ghi được và có dung lượng 67.108.864 byte theo `--tmpfs`. | Chưa đo |
| RAM | Cấu hình lab không đặt giới hạn RAM riêng. | `memory.max=536870912` từ `--memory`. | Chưa đo |
| CPU | Cấu hình lab không đặt giới hạn CPU riêng. | `cpu.max=100000 100000` từ `--cpus`. | Chưa đo |

`--cap-drop ALL` cho `CapEff=0000000000000000` và `--security-opt no-new-privileges` cho `NoNewPrivs=1`. Giới hạn dung lượng ở đây áp dụng cho `/tmp`. Nếu gắn thêm một volume ghi được, quota của volume đó cần được kiểm tra riêng. [Giá trị quan sát](evidence/docker-resource-controls.txt)

## Demo · Agent vs. Infra

Trong Docker Compose, yêu cầu hợp lệ nhận `200`, tool không cấp quyền nhận `403 CAPABILITY_DENIED`, đích ngoài allowlist nhận `403 ALLOWLIST_DENIED`, và lần gọi hợp lệ thứ tư nhận `429 BUDGET_BREAKER`. Agent ghi được tệp kiểm tra trong thư mục mã, nhận `EROFS` khi ghi `/tmp`, không thấy manifest và không phân giải được `pypi.org` khi gọi trực tiếp. Proxy của demo trả kết quả mô phỏng sau kiểm tra quyền. Các container và mạng của dự án demo đã được dừng sau khi thu log. [Kiểm tra từ agent](evidence/docker-compose-controls.txt) · [Log proxy](evidence/docker-compose-proxy.txt)
