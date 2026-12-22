# CTF: săn bằng chứng

Mọi thử thách giải bằng **thu thập và đọc** (đúng việc của auditor), không cần khai thác. Flag sinh ngẫu nhiên cho từng lần cài,
dạng `FLAG{<ID>_<12 ký tự hex>}`.

`ctf list` hiển thị flag **đã che**, chỉ lộ 2 ký tự đầu và 2 ký tự cuối của phần ngẫu nhiên, ví dụ `FLAG{U1_a2********72}`.
Dùng nó để biết mình tìm đúng thứ cần tìm trước khi nộp. Hệ thống chỉ lưu mã băm và bản che, không lưu flag thật.
Trên máy chủ cũng gọi được: `.\lab.ps1 ctf list` hoặc `./lab.sh ctf list`.

Trong toolbox (`.\lab.ps1 toolbox`):

```text
bash /lab/ctf.sh setup              # cài thử thách (cần cả 3 cụm đang chạy)
bash /lab/ctf.sh list               # đề bài
bash /lab/ctf.sh submit U1 'FLAG{U1_...}'
bash /lab/ctf.sh hint U1            # dùng gợi ý: còn một nửa điểm
bash /lab/ctf.sh score
bash /lab/ctf.sh clean              # gỡ toàn bộ
```

| Nhóm | ID | Kỹ năng | Bài |
|---|---|---|---|
| Không xác thực | U1–U4, Q5 | quét cổng, HTTP header, TLS, API/kubelet cấu hình sai | 2 |
| Xác thực API (quyền thấp) | A1, A2 | kiểm kê, RBAC | 2 |
| Xác thực host | H1, H2 | quyền file, journal | 2 |
| Xác thực host | H3, H4 | audit log, datastore | 4 |
| Đọc kết quả công cụ | Q1, Q2 | kube-bench | 3 |
| Đọc kết quả công cụ | Q3 | tiêu chuẩn riêng | 5 |
| Đọc kết quả công cụ | Q4 | báo cáo Nessus | 6 |

Quy tắc:

- Với nhóm A, chỉ dùng `/reports/ctf/auditor-<cụm>.yaml` (đừng dùng `kc`, vốn là quyền admin).
- Nhóm U không dùng SSH hay kubeconfig.
- Lời giải: [dap-an/ctf.md](dap-an/ctf.md) — xem sau khi đã thử.
- Sau `setup`, cụm có thêm vài workload nên điểm Kubescape/Trivy khác một chút; chạy `clean` trước khi lấy số đo chuẩn.
- Nếu tạo lại cụm (`reset`), chạy lại `setup`.
