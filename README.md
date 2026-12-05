# NetSecExam — Bộ công cụ Java hỗ trợ thi thực hành An toàn Mạng (TCP Client & Phân tích Log)

Bộ công cụ viết bằng **Java thuần (không cần thư viện ngoài)** phục vụ bài thi thực hành phân tích log mạng và giao tiếp với `server.exe` qua giao thức TCP/JSON.

---

## 1. Quy trình làm bài thi thực tế

Theo quy trình chuẩn của đề thi:
1. Tải file `.zip` đề thi -> giải nén và chạy `server.exe` để lấy **địa chỉ máy (`IP/Host`)** và **cổng (`Port`)**.
2. Kết nối tới server qua **TCP** và gửi chuỗi **JSON** chứa thông tin sinh viên (`tên`, `mã sinh viên`).
3. Nhận đề bài (5 câu hỏi) và lấy **file log** đi kèm (nằm trong thư mục giải nén hoặc server gửi trực tiếp qua TCP).
4. Phân tích log để tìm câu trả lời cho **5 câu hỏi**.
5. **Submit** đáp án 5 câu lên server qua TCP.

Project này cung cấp sẵn **nhiều chế độ chạy** tương ứng với từng cách hoạt động của `server.exe`, giúp bạn xử lý trơn tru cả trường hợp chuẩn lẫn biến thể.

---

## 2. Cấu trúc Project

```text
NetSecExam/
├── src/netsec/exam/
│   ├── ExamSessionRunner.java     # [Cách 1 - Khuyên dùng] Giữ 1 kết nối TCP xuyên suốt (đăng ký -> đợi phân tích -> Enter nộp bài)
│   ├── Step1_GetTask.java         # [Cách 2 - Bước 1] Kết nối gửi thông tin SV và nhận đề bài (đóng socket sau khi nhận)
│   ├── Step2_SubmitAnswers.java   # [Cách 2 - Bước 3] Mở kết nối mới để nộp đáp án 5 câu
│   ├── ExamTcpClient.java         # Lớp TCP client dùng chung cho Step1 & Step2
│   ├── InteractiveTcpClient.java  # [Cách 3 - Dự phòng đa năng] Console TCP tương tác 2 luồng thời gian thực
│   ├── MockExamServer.java        # [Cách 4 - Thi thử] Server giả lập chạy tại 127.0.0.1:9999 để luyện tập trước khi thi
│   ├── Step3_AnalyzeLog.java      # Bộ phân tích log & in báo cáo tổng hợp + tóm tắt nhanh đáp án
│   ├── LogParser.java             # Đọc log tcpdump (có/thiếu ngày, IP/IP6/ARP, tên service) & CSV/TSV Wireshark
│   ├── AttackDetector.java        # 11 nhóm luật phát hiện tấn công với thuật toán cửa sổ trượt O(N)
│   ├── Packet.java                # Mô hình 1 dòng log/gói tin đã bóc tách
│   ├── Alert.java                 # Mô hình cảnh báo (severity, category, attackerIp, victimIp, targetPort, hitCount...)
│   └── JsonHelper.java            # Tạo & trích xuất JSON phẳng không cần thư viện ngoài
├── logs/
│   ├── network_attack_sample.log                      # Log mẫu tcpdump có SYN Flood, ICMP Flood, Port Scan (dùng cho MockExamServer)
│   ├── tcpdump_traffic_sample.txt                     # Log mẫu tcpdump thiếu ngày + dùng tên service (.domain, .http)
│   ├── _d14814ba328c4a9ba220c79c7ada710b_HTTP-log-1.csv # Log mẫu định dạng CSV xuất từ Wireshark
│   └── answers.txt                                    # File mẫu nhập đáp án dạng key=value
└── docs/
    └── Ke_Hoach_On_Thi_Va_Chuan_Bi_Thuc_Hanh_Phan_Tich_Log.docx
```

---

## 3. Yêu cầu môi trường & Cách biên dịch / chạy

### Yêu cầu
- **JDK** (project hiện cấu hình **JDK 25** trong IntelliJ IDEA; có thể biên dịch với các bản JDK hiện đại hỗ trợ `Path.of`, `Files.readString`, `Set.of`).
- Không cần Maven/Gradle hay thư viện bên thứ ba.

### Chạy trong IntelliJ IDEA
Mở thư mục project `NetSecExam` -> mở class cần chạy -> bấm nút **Run (`▶`)** cạnh hàm `main`.

### Chạy bằng Terminal (PowerShell / CMD)
Biên dịch toàn bộ mã nguồn (chú ý `-encoding UTF-8` để hiển thị đúng tiếng Việt):

```powershell
javac -encoding UTF-8 -d out/production/NetSecExam src/netsec/exam/*.java
```

Chạy một class bất kỳ (ví dụ `Step3_AnalyzeLog`):

```powershell
java -cp out/production/NetSecExam netsec.exam.Step3_AnalyzeLog
```

> **Mẹo PowerShell (Windows):** Nếu console bị lỗi font tiếng Việt, chạy `chcp 65001` và thêm tham số `"-Dstdout.encoding=UTF-8"` khi gọi `java`:
> ```powershell
> chcp 65001
> java "-Dstdout.encoding=UTF-8" -cp out/production/NetSecExam netsec.exam.Step3_AnalyzeLog
> ```

---

## 4. Các cách chạy khác nhau dựa trên các class đã có

Tùy theo cách `server.exe` của đề thi hoạt động, bạn chọn một trong các luồng sau:

### Cách 1: Dùng `ExamSessionRunner` — Giữ 1 kết nối TCP xuyên suốt *(Khuyên dùng mặc định)*
**Khi nào dùng:** `server.exe` giữ socket mở sau bước đăng ký và chờ bạn gửi bài nộp trên **cùng kết nối đó** (hoặc khi bạn chưa rõ server có đóng socket giữa chừng hay không).

**Trình tự thực hiện:**
1. Sửa `SERVER_HOST`, `SERVER_PORT`, `STUDENT_NAME`, `STUDENT_ID` trong `ExamSessionRunner.java`.
2. Chạy `ExamSessionRunner`:
   - Chương trình kết nối TCP và gửi JSON đăng ký (`{"name": "...", "student_id": "..."}`).
   - Tự động lưu đề bài nhận được vào `logs/server_response.txt`.
   - Tự động tạo file `logs/answers.txt` và **tạm dừng giữ kết nối TCP** chờ bạn bấm `Enter`.
3. Cập nhật `LOG_FILE_PATH` trong `Step3_AnalyzeLog.java` rồi chạy `Step3_AnalyzeLog` ở cửa sổ/tab Run thứ hai để xem kết quả phân tích.
4. Mở `logs/answers.txt`, sửa đúng tên key và giá trị 5 câu hỏi rồi bấm `Ctrl+S`:
   ```properties
   q1=SYN_FLOOD
   q2=192.0.2.55
   q3=10.10.20.10
   q4=80
   q5=25
   ```
5. Quay lại cửa sổ đang chạy `ExamSessionRunner` và nhấn phím **Enter** để gửi bài nộp.

---

### Cách 2: Dùng bộ tách bước `Step1_GetTask` → `Step3_AnalyzeLog` → `Step2_SubmitAnswers`
**Khi nào dùng:** `server.exe` ngắt kết nối ngay sau khi trả đề bài ở bước 1 và cho phép mở **socket mới** để nộp bài ở bước 2.

**Trình tự thực hiện:**
1. Cập nhật `SERVER_HOST`, `SERVER_PORT`, `STUDENT_NAME`, `STUDENT_ID` trong `ExamTcpClient.java`.
2. Chạy **`Step1_GetTask`** -> kiểm tra đề bài và format nộp tại `logs/server_response.txt`.
3. Chỉnh `LOG_FILE_PATH` trong `Step3_AnalyzeLog.java` -> chạy **`Step3_AnalyzeLog`** để lấy đáp án 5 câu.
4. Mở `Step2_SubmitAnswers.java`, điền đáp án vào `Map<String, Object> answers`, chỉnh `includeStudentInfo` (`true`/`false` tùy đề) -> chạy **`Step2_SubmitAnswers`**.

---

### Cách 3: Dùng `InteractiveTcpClient` — Console tương tác thời gian thực *(Dự phòng mọi tình huống bất ngờ)*
**Khi nào dùng:** `server.exe` không dùng cấu trúc gửi 1 JSON Map thông thường (ví dụ hỏi từng câu, bắt gửi mảng JSON, bắt nộp file, hoặc bắn thẳng nội dung log qua TCP).

**Các lệnh tích hợp sẵn tại dấu nhắc `>`:**
- `:reg` — Gửi nhanh JSON đăng ký (`STUDENT_NAME`, `STUDENT_ID`).
- `:submit` — Đọc `logs/answers.txt`, đóng gói thành JSON Object và gửi đi.
- `:sendfile <đường_dẫn>` — Gửi toàn bộ nội dung 1 file (ví dụ: `:sendfile logs/report.json`).
- `:exit` — Đóng socket và thoát.
- *Gõ bất kỳ chuỗi nào khác + Enter* — Gửi nguyên văn chuỗi đó qua TCP.

**Bảng xử lý nhanh các tình huống bất ngờ của `server.exe`:**

| Tình huống `server.exe` yêu cầu | Cách thao tác ngay trên Console của `InteractiveTcpClient` |
| --- | --- |
| Gửi không phải dạng JSON Map (VD: mảng JSON `["SYN_FLOOD", "192.0.2.55", ...]` hoặc chuỗi thuần `"HO_TEN_CUA_BAN - MSV_CUA_BAN"`) | Gõ trực tiếp mảng JSON hoặc chuỗi đó vào dấu nhắc `>` rồi nhấn **Enter**. |
| Gửi từng lần / Hỏi đáp từng câu (VD: server hỏi `"Nhap ten:"` → gửi tên → `"Cau 1:"` → gửi đáp án câu 1...) | Luồng nhận chạy nền sẽ tự in từng câu hỏi lên Console; bạn chỉ việc gõ đáp án từng câu vào dấu nhắc `>` rồi **Enter** cho đến hết 5 câu. |
| Server gửi thẳng nội dung file log qua TCP (thay vì tạo file sẵn trong thư mục) | Mọi dữ liệu server gửi về được tự động ghi nối tiếp vào `logs/server_stream.txt`. Mở file này, xóa phần lời chào/câu hỏi ở đầu hoặc cuối (nếu có) rồi trỏ `Step3_AnalyzeLog` vào đọc. |
| Server yêu cầu gửi nguyên một file lên (`.json` hoặc `.txt`) | Đặt file cần gửi vào thư mục `logs/`, sau đó gõ `:sendfile logs/ten_file.json` tại dấu nhắc `>` và **Enter**. |

---

### Cách 4: Thi thử tại máy với `MockExamServer`
Dùng để luyện tập thao tác trơn tru trước khi thi (không cần sửa `SERVER_HOST`/`SERVER_PORT` vì mặc định đều là `127.0.0.1:9999`):

1. Chạy **`MockExamServer`** (terminal 1 hoặc IntelliJ Run 1):
   ```powershell
   java -cp out/production/NetSecExam netsec.exam.MockExamServer
   ```
2. Thử chạy **`ExamSessionRunner`** (Cách 1) hoặc **`Step1_GetTask` → `Step2_SubmitAnswers`** (Cách 2) hoặc **`InteractiveTcpClient`** (Cách 3) ở terminal 2.
3. Trong đề mẫu của `MockExamServer`, server yêu cầu phân tích `logs/network_attack_sample.log`:
   - Sửa `LOG_FILE_PATH` trong `Step3_AnalyzeLog.java` thành `"logs/network_attack_sample.log"` và chạy để lấy kết quả (kết quả mẫu trùng khớp với `logs/answers.txt`).
   - Quay lại nộp bài và kiểm tra phản hồi `{"status": "SUBMITTED", "score": "5/5", ...}`.

---

### Cách 5: Chạy phân tích log độc lập (`Step3_AnalyzeLog`)
**Khi nào dùng:** Khi bạn chỉ cần dùng Java để phân tích nhanh file log đề bài (ví dụ nộp bài qua tool khác hoặc tự viết script Python/C để gửi TCP).

Chỉ cần sửa `LOG_FILE_PATH` trong `Step3_AnalyzeLog.java` và chạy:
```powershell
java -cp out/production/NetSecExam netsec.exam.Step3_AnalyzeLog
```

---

## 5. Hướng dẫn tùy biến toàn bộ biến `[THAY ĐỔI KHI THI]`

Các vị trí cần sửa khi đi thi đều được đánh dấu comment `[THAY ĐỔI KHI THI]` trong mã nguồn:

### 5.1. Thông tin Server & Sinh viên (Sửa đồng bộ khi đổi chế độ chạy)
| File | Tên biến / Vị trí | Giá trị mặc định | Khi nào cần thay đổi |
| --- | --- | --- | --- |
| `ExamSessionRunner.java`<br>`ExamTcpClient.java`<br>`InteractiveTcpClient.java` | `SERVER_HOST` | `"127.0.0.1"` | Đổi thành IP / hostname do `server.exe` in ra. |
| `ExamSessionRunner.java`<br>`ExamTcpClient.java`<br>`InteractiveTcpClient.java` | `SERVER_PORT` | `9999` | Đổi thành số cổng do `server.exe` in ra. |
| `ExamSessionRunner.java`<br>`ExamTcpClient.java`<br>`InteractiveTcpClient.java` | `STUDENT_NAME` | `"HO_TEN_CUA_BAN"` | Điền họ tên chính xác theo quy định (có dấu hoặc không dấu tùy đề). |
| `ExamSessionRunner.java`<br>`ExamTcpClient.java`<br>`InteractiveTcpClient.java` | `STUDENT_ID` | `"MSV_CUA_BAN"` | Điền mã sinh viên của bạn. |
| `ExamSessionRunner.java` | `INCLUDE_STUDENT_INFO_ON_SUBMIT` | `true` | Đặt `false` nếu gói nộp bài chỉ được chứa đúng 5 key đáp án. |
| `Step2_SubmitAnswers.java` | `includeStudentInfo` | `true` | Đặt `false` nếu gói nộp bài ở Cách 2 không kèm `name` & `student_id`. |
| `ExamSessionRunner.java` (dòng 42-43)<br>`ExamTcpClient.java` (dòng 73-74)<br>`InteractiveTcpClient.java` (dòng 74-75) | Key `"name"`, `"student_id"` | `"name"`, `"student_id"` | Đổi tên key nếu đề yêu cầu khác (VD: `"ho_ten"`, `"msv"`, `"studentId"`...). Lưu ý sửa cả chỗ nộp bài nếu `INCLUDE_STUDENT_INFO_ON_SUBMIT = true`. |

### 5.2. Định dạng nộp đáp án
- **Trong `logs/answers.txt`** (dùng cho `ExamSessionRunner` và lệnh `:submit` của `InteractiveTcpClient`):
  - Viết dạng `key=value` mỗi câu 1 dòng, bỏ qua dòng trống và dòng bắt đầu bằng `#`.
  - Số nguyên thuần túy (như `80`, `25`) tự động được gửi dạng JSON Number (`80`); số bắt đầu bằng `0` có nhiều chữ số (như `0123`) hoặc chuỗi bọc trong `"..."` sẽ được gửi dạng JSON String.
  - Sửa lại tên key (`q1`..`q5`) theo đúng `submit_format` trong `logs/server_response.txt`.
- **Trong `Step2_SubmitAnswers.java`**:
  - Sửa các dòng `answers.put("q1", ...)` đến `"q5"`. Chuỗi đặt trong `"..."`, số nguyên viết trực tiếp không ngoặc kép.

### 5.3. File log đầu vào, Ngày cơ sở & Chế độ hiển thị (`Step3_AnalyzeLog` & `LogParser`)
| File | Tên biến | Mặc định | Ý nghĩa & Cách tùy biến |
| --- | --- | --- | --- |
| `Step3_AnalyzeLog.java` | `LOG_FILE_PATH` | `"logs/_d14814ba328c4a9ba220c79c7ada710b_HTTP-log-1.csv"` | Trỏ tới file log đề bài vừa giải nén (VD: `"logs/exam.log"` hoặc đường dẫn tuyệt đối). |
| `Step3_AnalyzeLog.java` | `PRINT_PACKET_DETAILS` | `false` | Đặt `true` để in thêm **Mục 9: Chi tiết từng dòng gói tin đã bóc tách** (timestamp, `src:port -> dst:port`, cờ TCP + giải nghĩa, độ dài). Rất hữu ích khi đề trích từng dòng `tcpdump` để hỏi. |
| `LogParser.java` | `DEFAULT_BASE_DATE` | `"2026-09-09"` | Ngày giả định dùng khi log `tcpdump` chỉ có giờ (`14:18:32.192571`) hoặc log CSV Wireshark dùng thời gian tương đối (`3.144521` giây). |
| `LogParser.java` | `SERVICE_PORTS` | Map 23 service phổ biến (`http`→80, `domain`→53, `ssh`→22...) | Bổ sung `SERVICE_PORTS.put("ten_dich_vu", port)` nếu log đề bài dùng tên dịch vụ lạ thay cho số cổng. |

### 5.4. Ngưỡng phát hiện tấn công (`AttackDetector.java`)
Khi file log đề thi có ít hoặc nhiều gói hơn bình thường (ví dụ bộ log ngắn chỉ có 10 gói SYN flood hoặc 4 cổng bị quét), hãy hạ/tăng các ngưỡng `public static` ở đầu file `AttackDetector.java`:

| Biến | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `WINDOW_SECONDS` | `60` | Độ dài cửa sổ thời gian trượt (giây). |
| `SYN_FLOOD_THRESHOLD` | `20` | Số gói TCP thuần `SYN` (`S`, không có `.`) từ 1 IP nguồn vào cùng `(dstHost, dstPort)` trong cửa sổ. |
| `DDOS_SYN_THRESHOLD` | `40` | Tổng gói `SYN` từ 3 IP nguồn trở lên vào cùng `(dstHost, dstPort)` trong cửa sổ. |
| `PORT_SCAN_THRESHOLD` | `8` | Số lượng cổng đích **khác nhau** bị 1 IP nguồn gửi `SYN` tới cùng 1 đích. |
| `ICMP_FLOOD_THRESHOLD` | `15` | Số gói ICMP (trừ `echo reply`) từ 1 nguồn tới 1 đích trong cửa sổ. |
| `BRUTE_FORCE_THRESHOLD` | `6` | Số gói `SYN` lặp vào `AUTH_PORTS`, `HTTP POST`, hoặc `HTTP GET` vào `/login`, `/signin`, `/auth`, `/admin` trong cửa sổ. |
| `DNS_BURST_THRESHOLD` | `20` | Số truy vấn DNS từ 1 IP nguồn. |
| `RST_SPIKE_THRESHOLD` | `10` | Số gói TCP Reset (`R`) giữa cùng cặp `(srcHost, dstHost)`. |
| `BEACON_MIN_COUNT` | `5` | Số lần kết nối `SYN` tối thiểu để xét C2 Beaconing (chu kỳ trung bình `>= 5.0` giây). |
| `BEACON_MAX_JITTER` | `2.0` | Sai số chu kỳ tối đa (giây) cho C2 Beaconing. |
| `MAC_FLOOD_THRESHOLD` | `20` | Số lượng địa chỉ MAC nguồn **khác nhau** trong cửa sổ thời gian (phát hiện `MAC_FLOODING`). |
| `SENSITIVE_PORTS` | `{21, 23, 25, 3306, 3389, 5432}` | Danh sách cổng dịch vụ nhạy cảm cần cảnh báo khi có truy cập. |
| `AUTH_PORTS` | `{21, 22, 23, 25, 110, 143, 445, 587, 993, 995, 1433, 3306, 3389, 5432}` | Danh sách cổng xác thực dùng để phát hiện Brute Force. |

### 5.5. Truy vấn biến thể nhanh (`Step3_AnalyzeLog.runCustomQueries`)
Nếu đề thi hỏi thêm các câu biến thể ngoài 10 luật mặc định (ví dụ: *"Có bao nhiêu gói trong khoảng từ 09:00:05 đến 09:00:10?"* hoặc *"Tổng dung lượng payload (bytes) của IP X?"*):
1. Trong `Step3_AnalyzeLog.main(...)`, thêm lời gọi `runCustomQueries(parsed.packets);` ở cuối khối `try`.
2. Chỉnh giá trị `fromTime`, `toTime` và `targetSrcIp` bên trong hàm `runCustomQueries(...)` rồi chạy lại `Step3_AnalyzeLog`.

### 5.6. Tùy biến đề thi thử (`MockExamServer.java`)
- Sửa `PORT` (mặc định `9999`) nếu cần kiểm tra port khác.
- Sửa chuỗi JSON `taskResponse` trong `handleClient(...)` để giả lập các bộ 5 câu hỏi hoặc `submit_format` khác nhau.

---

## 6. Danh sách tấn công, Bóc tách `tcpdump` & Định dạng log hỗ trợ

- **11 nhóm luật phát hiện trong `AttackDetector`:**
  - `SYN_FLOOD` (`HIGH`), `DDOS_SYN_FLOOD` (`HIGH`), `PORT_SCAN` (`HIGH`), `BRUTE_FORCE` (`HIGH`), `PING_OF_DEATH` (`HIGH` khi ICMP `length > 65535`), `ICMP_FLOOD` (`HIGH`), `MAC_FLOODING` (`HIGH` khi nhiều MAC nguồn khác nhau vượt `MAC_FLOOD_THRESHOLD`), `PLAINTEXT_HTTP` (`MEDIUM`), `SENSITIVE_PORT_ACCESS` (`MEDIUM`), `DNS_BURST` (`MEDIUM`), `DOMAIN_CHANGE` (`LOW` khi truy vấn `>= 2` domain), `TCP_RST_SPIKE` (`MEDIUM`), `SMURF_ATTACK` (`HIGH` khi ICMP tới `.255`), `IP_SPOOFING` (`HIGH` khi nguồn `127.x` hoặc `0.0.0.0`), `C2_BEACONING` (`MEDIUM`).
- **Bóc tách chi tiết `tcpdump` (phục vụ câu hỏi đọc từng dòng log & chuỗi chuyển hướng):**
  - **Timestamp:** hỗ trợ cả dạng đủ ngày (`2026-09-09 09:00:02.010421`) và dạng chỉ có giờ (`14:18:36.786501` — tự ghép `DEFAULT_BASE_DATE`).
  - **Endpoint & Tên dịch vụ:** tự đổi `.http`→`80`, `.https`→`443`, `.domain`→`53`, `.ssh`→`22`, `.ftp`→`21`, `.telnet`→`23`, `.smtp`→`25`, `.rdp`→`3389`, `.mysql`→`3306`...; gói `ICMP` không có port giữ nguyên `port = null`.
  - **TCP Flags & giải nghĩa:** tự động giải nghĩa các cờ xuất hiện trong Mục 5 (`S` = SYN, `S.` = SYN/ACK, `.` = ACK, `P` = PSH, `P.` = PSH/ACK, `F`/`F.` = FIN/FIN-ACK, `R`/`R.` = RST/RST-ACK, `U` = URG).
  - **Chi tiết ứng dụng (Mục 8 trong `Step3_AnalyzeLog`):** tự động in:
    - `[DNS]` + **`[CHUỖI PHIÊN DNS -> KẾT NỐI & CHÊNH LỆCH THỜI GIAN]`**: tự ghép `Domain -> Resolved IP`, thời điểm truy vấn, chênh lệch giây giữa các truy vấn, và `srcPort` kết nối TCP/HTTP tiếp theo (phục vụ nhận diện chuyển hướng/website giả mạo như `yummyrecipesforme.com` → `greatrecipesforme.com`).
    - `[HTTP Requests]` (`Method`, `Path`, `Version` như `GET / HTTP/1.1` hoặc `HTTP/2`) và `[HTTP Responses]` (`HTTP/1.1 200 OK ...`).
  - **In từng gói tin (Mục 9):** bật `PRINT_PACKET_DETAILS = true` trong `Step3_AnalyzeLog.java` (có thể thử ngay với `LOG_FILE_PATH = "logs/tcpdump_traffic_sample.txt"` hoặc `"logs/document.txt"`).
- **Lưu ý nhanh cho 2 dạng đề thi thường gặp:**
  - **Dạng 1 — Log tấn công tổng hợp (`document.txt` hoặc CSV xuất từ Excel/Wireshark):**
    - Khi thấy cả `SYN_FLOOD` và `DDOS_SYN_FLOOD`, kiểm tra kỹ câu hỏi hỏi về **1 IP tấn công chính** (`SYN_FLOOD`, VD `203.0.113.0`: 139 gói) hay **tổng từ nhiều nguồn** (`DDOS_SYN_FLOOD`, VD 8 IP: 146 gói).
    - Nếu file convert từ Excel/CSV có `port 0` ở dòng HTTP (VD `198.51.100.23.0 > 192.0.2.1.80`), đây là ký hiệu thiếu port nguồn trong log gốc — `PLAINTEXT_HTTP` vẫn đếm đủ cả 2 chiều `srcPort == 80` và `dstPort == 80`.
    - Nếu đề hỏi về lượng gói `RST/ACK` server phản hồi (VD `8` gói `< 10`), hãy hạ `RST_SPIKE_THRESHOLD` xuống mức phù hợp.
  - **Dạng 2 — Log đọc hiểu `tcpdump` / chuyển hướng DNS / Brute Force:**
    - Bật `PRINT_PACKET_DETAILS = true`, đọc Mục 5 (cờ TCP) và Mục 8 (DNS + chênh lệch thời gian + đổi `srcPort` + HTTP request).
    - Nếu gặp Brute Force vào cổng web không chuẩn (VD `8080`), thêm cổng vào `AUTH_PORTS` hoặc điều chỉnh `BRUTE_FORCE_THRESHOLD`.
- **Định dạng log `LogParser` hỗ trợ:**
  - `tcpdump` có ngày (`YYYY-MM-DD HH:MM:SS.xxxxxx ...`) hoặc không ngày (`HH:MM:SS.xxxxxx ...`), hỗ trợ `IP`, `IP6`, `ARP` (cả dạng `ARP, Request who-has / Reply is-at`) và tên service thay cho số cổng.
  - `tcpdump -e` có header Ethernet Layer-2 (`MAC_src > MAC_dst, ethertype IPv4/IPv6/ARP ...`) để bóc tách `srcMac`/`dstMac` phục vụ phát hiện `MAC_FLOODING`.
  - Bảng CSV/TSV xuất từ Wireshark (`No.,Time,Source,Destination,Protocol,Info`), tự nhận diện cột Source/Destination nếu là địa chỉ MAC.
  - Tự động bỏ qua dòng trống và dòng comment `#`, thống kê các dòng không nhận dạng được (`ignoredLines`).

---

## 7. Checklist nhanh trước khi bấm nộp bài

- [ ] Đã chạy `server.exe` và cập nhật đúng `SERVER_HOST`, `SERVER_PORT`?
- [ ] Đã thay `"HO_TEN_CUA_BAN"` và `"MSV_CUA_BAN"` ở đúng class client đang dùng?
- [ ] Đã kiểm tra tên key đăng ký (`name` / `student_id`...) và key nộp bài (`q1`..`q5`...) khớp với đề bài trong `logs/server_response.txt`?
- [ ] Đã kiểm tra kiểu dữ liệu từng câu (chuỗi vs số nguyên) trong `logs/answers.txt` hoặc `Step2_SubmitAnswers.java`?
- [ ] Đã kiểm tra `ignoredLines` trong output của `Step3_AnalyzeLog` xem có dòng log hợp lệ nào bị bỏ sót do sai format/thiếu `DEFAULT_BASE_DATE` không?
