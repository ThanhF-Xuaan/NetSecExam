package netsec.exam;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;

public class AttackDetector {

    // ================= [THAY ĐỔI KHI THI] BẢNG THAM SỐ NGƯỠNG PHÁT HIỆN =================
    public static int WINDOW_SECONDS = 60;          // Cửa sổ thời gian trượt (giây)
    public static int SYN_FLOOD_THRESHOLD = 20;     // Số gói SYN từ 1 nguồn vào 1 cổng đích
    public static int DDOS_SYN_THRESHOLD = 40;      // Tổng gói SYN từ NHIỀU nguồn vào 1 cổng đích (DDoS)
    public static int PORT_SCAN_THRESHOLD = 8;      // Số lượng cổng đích KHÁC NHAU bị quét bởi 1 nguồn
    public static int ICMP_FLOOD_THRESHOLD = 15;    // Số gói ICMP từ 1 nguồn vào 1 đích
    public static int BRUTE_FORCE_THRESHOLD = 6;    // Số lần thử kết nối lặp vào cổng xác thực / HTTP POST
    public static int DNS_BURST_THRESHOLD = 20;     // Số truy vấn DNS từ 1 nguồn
    public static int RST_SPIKE_THRESHOLD = 10;     // Số gói TCP Reset (RST)
    public static int BEACON_MIN_COUNT = 5;         // Số kết nối lặp đều đặn nghi C2 Beaconing
    public static double BEACON_MAX_JITTER = 2.0;   // Sai số chu kỳ tối đa (giây) cho C2 Beaconing
    public static int MAC_FLOOD_THRESHOLD = 20;     // Số lượng địa chỉ MAC nguồn khác nhau trong cửa sổ thời gian (MAC Flooding)

    // Danh sách các cổng nhạy cảm & cổng xác thực thường bị Brute Force
    public static final Set<Integer> SENSITIVE_PORTS = Set.of(21, 23, 25, 3306, 3389, 5432);
    public static final Set<Integer> AUTH_PORTS = Set.of(21, 22, 23, 25, 110, 143, 445, 587, 993, 995, 1433, 3306, 3389, 5432);
    // ====================================================================================

    public static class AnalysisReport {
        public int totalParsed;
        public List<Integer> ignoredLines;
        public LocalDateTime timeStart;
        public LocalDateTime timeEnd;
        public Map<String, Integer> topSources;
        public Map<String, Integer> topDestinations;
        public Map<Integer, Integer> topDstPorts;
        public Map<String, Integer> flagCounts;
        public Map<String, Integer> protocolCounts;
        public List<Alert> alerts;
    }

    // Kiểm tra gói TCP khởi tạo kết nối thuần túy (chỉ có S, không có ACK)
    public static boolean isPureSyn(Packet p) {
        String f = p.getFlags();
        return f.contains("S") && !f.contains(".");
    }

    public static boolean isRst(Packet p) {
        return p.getFlags().contains("R");
    }

    public static AnalysisReport analyzeAll(List<Packet> rawPackets, List<Integer> ignoredLines) {
        // Luôn sắp xếp gói tin tăng dần theo timestamp (Edge Case 10)
        List<Packet> packets = new ArrayList<>(rawPackets);
        packets.sort(Comparator.comparing(Packet::getTimestamp));

        AnalysisReport report = new AnalysisReport();
        report.totalParsed = packets.size();
        report.ignoredLines = ignoredLines;
        if (!packets.isEmpty()) {
            report.timeStart = packets.get(0).getTimestamp();
            report.timeEnd = packets.get(packets.size() - 1).getTimestamp();
        }

        // Thống kê tổng quan
        report.topSources = sortByValueDesc(countBy(packets, Packet::getSrcHost));
        report.topDestinations = sortByValueDesc(countBy(packets, Packet::getDstHost));

        Map<Integer, Integer> portMap = new HashMap<>();
        for (Packet p : packets) {
            if (p.getDstPort() != null) {
                portMap.merge(p.getDstPort(), 1, Integer::sum);
            }
        }
        report.topDstPorts = sortByValueDesc(portMap);
        report.flagCounts = sortByValueDesc(countBy(packets, p -> p.getFlags().isEmpty() ? "(NONE)" : p.getFlags()));
        report.protocolCounts = sortByValueDesc(countBy(packets, Packet::getProtocol));

        // Chạy toàn bộ các luật phát hiện tấn công
        List<Alert> alerts = new ArrayList<>();
        detectSynFlood(packets, alerts);
        detectDdosSynFlood(packets, alerts);
        detectPortScan(packets, alerts);
        detectBruteForce(packets, alerts);
        detectIcmpFloodAndPingOfDeath(packets, alerts);
        detectPlaintextHttpAndSensitivePorts(packets, alerts);
        detectDnsEvents(packets, alerts);
        detectTcpResets(packets, alerts);
        detectIpSpoofingAndSmurf(packets, alerts);
        detectC2Beaconing(packets, alerts);
        detectMacFlooding(packets, alerts);

        // Sắp xếp cảnh báo theo mức độ ưu tiên: HIGH -> MEDIUM -> LOW
        Map<String, Integer> rank = Map.of("HIGH", 1, "MEDIUM", 2, "LOW", 3);
        alerts.sort(Comparator.comparingInt(a -> rank.getOrDefault(a.getSeverity(), 9)));
        report.alerts = alerts;

        return report;
    }

    // 1. Phát hiện SYN Flood từ 1 nguồn vào cùng (dstHost, dstPort) bằng Sliding Window
    private static void detectSynFlood(List<Packet> packets, List<Alert> alerts) {
        Map<String, List<Packet>> groups = new LinkedHashMap<>();
        for (Packet p : packets) {
            if (isPureSyn(p) && p.getDstPort() != null) {
                String key = p.getSrcHost() + "|" + p.getDstHost() + "|" + p.getDstPort();
                groups.computeIfAbsent(key, k -> new ArrayList<>()).add(p);
            }
        }

        for (Map.Entry<String, List<Packet>> entry : groups.entrySet()) {
            List<Packet> items = entry.getValue();
            int maxInWindow = maxPacketsInWindow(items, WINDOW_SECONDS);
            if (maxInWindow >= SYN_FLOOD_THRESHOLD) {
                Packet first = items.get(0);
                Packet last = items.get(items.size() - 1);
                List<String> ev = buildSampleEvidence(items, 3);
                Alert alert = new Alert(
                        "HIGH", "SYN_FLOOD",
                        "Phát hiện tấn công TCP SYN Flood",
                        String.format("Nguồn %s gửi %d gói SYN (tối đa %d gói trong cửa sổ %ds) tới %s:%d từ %s đến %s.",
                                first.getSrcHost(), items.size(), maxInWindow, WINDOW_SECONDS,
                                first.getDstHost(), first.getDstPort(), first.getTimestamp(), last.getTimestamp()),
                        ev,
                        "Bật SYN cookies, giới hạn tốc độ (rate limit) tại firewall và chặn IP nguồn tấn công."
                ).withTargetInfo(first.getSrcHost(), first.getDstHost(), first.getDstPort(), items.size());
                alerts.add(alert);
            }
        }
    }

    // 2. Phát hiện DDoS SYN Flood phân tán từ NHIỀU IP nguồn vào cùng (dstHost, dstPort) (Edge Case 9)
    private static void detectDdosSynFlood(List<Packet> packets, List<Alert> alerts) {
        Map<String, List<Packet>> byTarget = new LinkedHashMap<>();
        for (Packet p : packets) {
            if (isPureSyn(p) && p.getDstPort() != null) {
                String key = p.getDstHost() + "|" + p.getDstPort();
                byTarget.computeIfAbsent(key, k -> new ArrayList<>()).add(p);
            }
        }

        for (List<Packet> items : byTarget.values()) {
            Set<String> distinctSources = new HashSet<>();
            for (Packet p : items) distinctSources.add(p.getSrcHost());

            int maxInWindow = maxPacketsInWindow(items, WINDOW_SECONDS);
            if (distinctSources.size() >= 3 && maxInWindow >= DDOS_SYN_THRESHOLD) {
                Packet first = items.get(0);
                Alert alert = new Alert(
                        "HIGH", "DDOS_SYN_FLOOD",
                        "Phát hiện tấn công DDoS SYN Flood phân tán từ nhiều nguồn",
                        String.format("Có %d IP nguồn khác nhau gửi tổng cộng %d gói SYN vào %s:%d.",
                                distinctSources.size(), items.size(), first.getDstHost(), first.getDstPort()),
                        buildSampleEvidence(items, 3),
                        "Kích hoạt giảm thiểu DDoS phân tán, SYN proxy và lọc lưu lượng bất thường ở biên mạng."
                ).withTargetInfo("MULTIPLE_SOURCES(" + distinctSources.size() + ")", first.getDstHost(), first.getDstPort(), items.size());
                alerts.add(alert);
            }
        }
    }

    // 3. Phát hiện Port Scan: 1 nguồn gửi SYN tới NHIỀU cổng đích khác nhau (Edge Case 8)
    private static void detectPortScan(List<Packet> packets, List<Alert> alerts) {
        Map<String, Set<Integer>> portsByPair = new LinkedHashMap<>();
        Map<String, List<Packet>> pktsByPair = new LinkedHashMap<>();

        for (Packet p : packets) {
            if (isPureSyn(p) && p.getDstPort() != null) {
                String pair = p.getSrcHost() + "|" + p.getDstHost();
                portsByPair.computeIfAbsent(pair, k -> new TreeSet<>()).add(p.getDstPort());
                pktsByPair.computeIfAbsent(pair, k -> new ArrayList<>()).add(p);
            }
        }

        for (Map.Entry<String, Set<Integer>> entry : portsByPair.entrySet()) {
            Set<Integer> scannedPorts = entry.getValue();
            if (scannedPorts.size() >= PORT_SCAN_THRESHOLD) {
                List<Packet> items = pktsByPair.get(entry.getKey());
                Packet first = items.get(0);
                Alert alert = new Alert(
                        "HIGH", "PORT_SCAN",
                        "Phát hiện rà quét cổng dịch vụ (Port Scan)",
                        String.format("Nguồn %s đã quét %d cổng khác nhau trên đích %s. Danh sách cổng: %s",
                                first.getSrcHost(), scannedPorts.size(), first.getDstHost(), scannedPorts),
                        buildSampleEvidence(items, 3),
                        "Chặn IP nguồn quét cổng, đóng các cổng không cần thiết theo nguyên tắc default deny."
                ).withTargetInfo(first.getSrcHost(), first.getDstHost(), null, scannedPorts.size());
                alerts.add(alert);
            }
        }
    }

    // 4. Phát hiện Brute Force: lặp kết nối TCP vào cổng xác thực (21,22,23,3389,3306...) hoặc HTTP POST
    private static void detectBruteForce(List<Packet> packets, List<Alert> alerts) {
        Map<String, List<Packet>> authAttempts = new LinkedHashMap<>();

        for (Packet p : packets) {
            boolean isAuthSyn = isPureSyn(p) && p.getDstPort() != null && AUTH_PORTS.contains(p.getDstPort());
            boolean isHttpPost = "POST".equalsIgnoreCase(p.getHttpMethod());
            boolean isHttpAuthGet = "GET".equalsIgnoreCase(p.getHttpMethod()) && isAuthWebPath(p.getHttpPath());
            if (isAuthSyn || isHttpPost || isHttpAuthGet) {
                int port = p.getDstPort() != null ? p.getDstPort() : 80;
                String key = p.getSrcHost() + "|" + p.getDstHost() + "|" + port;
                authAttempts.computeIfAbsent(key, k -> new ArrayList<>()).add(p);
            }
        }

        for (List<Packet> items : authAttempts.values()) {
            int maxInWindow = maxPacketsInWindow(items, WINDOW_SECONDS);
            if (maxInWindow >= BRUTE_FORCE_THRESHOLD) {
                Packet first = items.get(0);
                int port = first.getDstPort() != null ? first.getDstPort() : 80;
                Alert alert = new Alert(
                        "HIGH", "BRUTE_FORCE",
                        "Nghi vấn tấn công dò mật khẩu / lặp kết nối xác thực (Brute Force)",
                        String.format("Nguồn %s thực hiện %d lần kết nối/yêu cầu xác thực tới %s:%d trong cửa sổ %ds.",
                                first.getSrcHost(), items.size(), first.getDstHost(), port, WINDOW_SECONDS),
                        buildSampleEvidence(items, 3),
                        "Giới hạn số lần đăng nhập sai (rate limit/lockout), bật MFA và chỉ mở cổng quản trị từ VPN/allowlist."
                ).withTargetInfo(first.getSrcHost(), first.getDstHost(), port, items.size());
                alerts.add(alert);
            }
        }
    }

    // 5. Phát hiện ICMP Flood và Ping of Death (> 65535 bytes)
    private static void detectIcmpFloodAndPingOfDeath(List<Packet> packets, List<Alert> alerts) {
        Map<String, List<Packet>> icmpByPair = new LinkedHashMap<>();

        for (Packet p : packets) {
            if ("ICMP".equalsIgnoreCase(p.getProtocol())) {
                // Kiểm tra Ping of Death (> 64 KB = 65535 byte)
                if (p.getLength() != null && p.getLength() > 65535) {
                    Alert pod = new Alert(
                            "HIGH", "PING_OF_DEATH",
                            "Phát hiện gói tin ICMP quá kích thước hợp lệ (Ping of Death)",
                            String.format("Nguồn %s gửi gói ICMP dài %d byte (> 65535 byte) tới %s tại dòng %d.",
                                    p.getSrcHost(), p.getLength(), p.getDstHost(), p.getLineNo()),
                            List.of("Line " + p.getLineNo() + ": " + p.getRawLine()),
                            "Cập nhật bản vá hệ điều hành và lọc bỏ các gói tin ICMP phân mảnh bất thường."
                    ).withTargetInfo(p.getSrcHost(), p.getDstHost(), null, 1);
                    alerts.add(pod);
                }

                // Chỉ đếm ICMP request (hoặc toàn bộ ICMP nếu log không ghi rõ type)
                String d = p.getDetail().toLowerCase();
                if (!d.contains("echo reply")) {
                    String pair = p.getSrcHost() + "|" + p.getDstHost();
                    icmpByPair.computeIfAbsent(pair, k -> new ArrayList<>()).add(p);
                }
            }
        }

        for (List<Packet> items : icmpByPair.values()) {
            int maxInWindow = maxPacketsInWindow(items, WINDOW_SECONDS);
            if (maxInWindow >= ICMP_FLOOD_THRESHOLD) {
                Packet first = items.get(0);
                Alert alert = new Alert(
                        "HIGH", "ICMP_FLOOD",
                        "Phát hiện tấn công làm ngập ICMP (ICMP Flood)",
                        String.format("Nguồn %s gửi %d gói ICMP tới %s (tối đa %d gói/%ds).",
                                first.getSrcHost(), items.size(), first.getDstHost(), maxInWindow, WINDOW_SECONDS),
                        buildSampleEvidence(items, 3),
                        "Giới hạn băng thông ICMP (rate limiting) hoặc chặn ICMP echo request từ bên ngoài."
                ).withTargetInfo(first.getSrcHost(), first.getDstHost(), null, items.size());
                alerts.add(alert);
            }
        }
    }

    // 6. Phát hiện HTTP không mã hóa & truy cập cổng nhạy cảm
    private static void detectPlaintextHttpAndSensitivePorts(List<Packet> packets, List<Alert> alerts) {
        List<Packet> httpPkts = new ArrayList<>();
        Map<Integer, List<Packet>> sensitiveHits = new LinkedHashMap<>();

        for (Packet p : packets) {
            boolean isHttpTraffic = (p.getDstPort() != null && p.getDstPort() == 80)
                    || (p.getSrcPort() != null && p.getSrcPort() == 80)
                    || "HTTP".equalsIgnoreCase(p.getProtocol())
                    || p.getHttpMethod() != null
                    || p.getHttpStatus() != null;
            if (isHttpTraffic) {
                httpPkts.add(p);
            }
            if (p.getDstPort() != null && SENSITIVE_PORTS.contains(p.getDstPort())) {
                sensitiveHits.computeIfAbsent(p.getDstPort(), k -> new ArrayList<>()).add(p);
            }
        }

        if (!httpPkts.isEmpty()) {
            Packet first = httpPkts.get(0);
            Alert alert = new Alert(
                    "MEDIUM", "PLAINTEXT_HTTP",
                    "Phát hiện lưu lượng web HTTP không mã hóa",
                    String.format("Có %d gói tin HTTP truyền văn bản rõ (ví dụ %s -> %s:80), dễ bị nghe lén.",
                            httpPkts.size(), first.getSrcHost(), first.getDstHost()),
                    buildSampleEvidence(httpPkts, 3),
                    "Chuyển hướng toàn bộ lưu lượng sang HTTPS/TLS (cổng 443)."
            ).withTargetInfo(first.getSrcHost(), first.getDstHost(), 80, httpPkts.size());
            alerts.add(alert);
        }

        for (Map.Entry<Integer, List<Packet>> entry : sensitiveHits.entrySet()) {
            List<Packet> items = entry.getValue();
            Packet first = items.get(0);
            Alert alert = new Alert(
                    "MEDIUM", "SENSITIVE_PORT_ACCESS",
                    "Phát hiện truy cập tới cổng dịch vụ nhạy cảm (Port " + entry.getKey() + ")",
                    String.format("Có %d gói tin truy cập cổng %d (%s -> %s).",
                            items.size(), entry.getKey(), first.getSrcHost(), first.getDstHost()),
                    buildSampleEvidence(items, 2),
                    "Kiểm tra allowlist nguồn được phép truy cập và vô hiệu hóa các dịch vụ cũ không mã hóa như Telnet/FTP."
            ).withTargetInfo(first.getSrcHost(), first.getDstHost(), entry.getKey(), items.size());
            alerts.add(alert);
        }
    }

    // 7. Phát hiện DNS Burst & Domain Change
    private static void detectDnsEvents(List<Packet> packets, List<Alert> alerts) {
        Map<String, List<Packet>> dnsBySrc = new LinkedHashMap<>();
        Set<String> distinctDomains = new LinkedHashSet<>();
        List<Packet> domainQueryPkts = new ArrayList<>();

        for (Packet p : packets) {
            if (p.getDnsQuery() != null) {
                dnsBySrc.computeIfAbsent(p.getSrcHost(), k -> new ArrayList<>()).add(p);
                distinctDomains.add(p.getDnsQuery());
                domainQueryPkts.add(p);
            }
        }

        for (Map.Entry<String, List<Packet>> entry : dnsBySrc.entrySet()) {
            List<Packet> items = entry.getValue();
            if (items.size() >= DNS_BURST_THRESHOLD) {
                Packet first = items.get(0);
                Alert alert = new Alert(
                        "MEDIUM", "DNS_BURST",
                        "Phát hiện truy vấn DNS bùng phát bất thường",
                        String.format("Nguồn %s gửi %d truy vấn DNS tới %s.",
                                first.getSrcHost(), items.size(), first.getDstHost()),
                        buildSampleEvidence(items, 3),
                        "Kiểm tra dấu hiệu DNS tunneling hoặc phần mềm độc hại trên máy trạm nguồn."
                ).withTargetInfo(first.getSrcHost(), first.getDstHost(), 53, items.size());
                alerts.add(alert);
            }
        }

        if (distinctDomains.size() >= 2) {
            Packet first = domainQueryPkts.get(0);
            Alert alert = new Alert(
                    "LOW", "DOMAIN_CHANGE",
                    "Phát hiện truy vấn chuyển đổi qua nhiều tên miền khác nhau",
                    "Các tên miền được truy vấn theo thứ tự: " + distinctDomains,
                    buildSampleEvidence(domainQueryPkts, 3),
                    "Đối chiếu HTTP redirect, lịch sử trình duyệt và threat intelligence để xác minh."
            ).withTargetInfo(first.getSrcHost(), first.getDstHost(), 53, distinctDomains.size());
            alerts.add(alert);
        }
    }

    // 8. Phát hiện tăng đột biến TCP Reset (RST)
    private static void detectTcpResets(List<Packet> packets, List<Alert> alerts) {
        Map<String, List<Packet>> rstByPair = new LinkedHashMap<>();
        for (Packet p : packets) {
            if (isRst(p)) {
                String pair = p.getSrcHost() + "|" + p.getDstHost();
                rstByPair.computeIfAbsent(pair, k -> new ArrayList<>()).add(p);
            }
        }

        for (List<Packet> items : rstByPair.values()) {
            if (items.size() >= RST_SPIKE_THRESHOLD) {
                Packet first = items.get(0);
                Alert alert = new Alert(
                        "MEDIUM", "TCP_RST_SPIKE",
                        "Phát hiện tăng đột biến gói tin TCP Reset (RST)",
                        String.format("Có %d gói TCP RST từ %s tới %s (có thể do port scan vào cổng đóng hoặc lỗi ứng dụng).",
                                items.size(), first.getSrcHost(), first.getDstHost()),
                        buildSampleEvidence(items, 3),
                        "Đối chiếu với firewall log và trạng thái dịch vụ trên máy chủ."
                ).withTargetInfo(first.getSrcHost(), first.getDstHost(), first.getDstPort(), items.size());
                alerts.add(alert);
            }
        }
    }

    // 9. Phát hiện IP Spoofing (Private IP giả mạo ra/vào) & Smurf Attack (ICMP tới Broadcast)
    private static void detectIpSpoofingAndSmurf(List<Packet> packets, List<Alert> alerts) {
        List<Packet> smurfPkts = new ArrayList<>();
        List<Packet> spoofPkts = new ArrayList<>();

        for (Packet p : packets) {
            // Smurf: ICMP gửi tới địa chỉ broadcast (.255)
            if ("ICMP".equalsIgnoreCase(p.getProtocol()) && p.getDstHost().endsWith(".255")) {
                smurfPkts.add(p);
            }
            // IP Spoofing cơ bản: nguồn là loopback 127.x hoặc địa chỉ không hợp lệ 0.0.0.0 trên mạng
            if (p.getSrcHost().startsWith("127.") || p.getSrcHost().equals("0.0.0.0")) {
                spoofPkts.add(p);
            }
        }

        if (!smurfPkts.isEmpty()) {
            Packet first = smurfPkts.get(0);
            Alert alert = new Alert(
                    "HIGH", "SMURF_ATTACK",
                    "Nghi vấn tấn công khuếch đại Smurf (ICMP tới Broadcast)",
                    String.format("Phát hiện %d gói ICMP gửi tới địa chỉ broadcast %s với IP nguồn %s.",
                            smurfPkts.size(), first.getDstHost(), first.getSrcHost()),
                    buildSampleEvidence(smurfPkts, 3),
                    "Bật ingress/egress filtering và tắt chuyển tiếp ICMP broadcast trên router."
            ).withTargetInfo(first.getSrcHost(), first.getDstHost(), null, smurfPkts.size());
            alerts.add(alert);
        }

        if (!spoofPkts.isEmpty()) {
            Packet first = spoofPkts.get(0);
            Alert alert = new Alert(
                    "HIGH", "IP_SPOOFING",
                    "Phát hiện gói tin có địa chỉ IP nguồn giả mạo (IP Spoofing)",
                    String.format("Phát hiện %d gói tin mang IP nguồn bất thường %s gửi tới %s.",
                            spoofPkts.size(), first.getSrcHost(), first.getDstHost()),
                    buildSampleEvidence(spoofPkts, 3),
                    "Cấu hình ingress/egress filtering tại tường lửa biên."
            ).withTargetInfo(first.getSrcHost(), first.getDstHost(), first.getDstPort(), spoofPkts.size());
            alerts.add(alert);
        }
    }

    // 10. Phát hiện C2 Beaconing: kết nối lặp theo chu kỳ thời gian đều đặn
    private static void detectC2Beaconing(List<Packet> packets, List<Alert> alerts) {
        Map<String, List<Packet>> synGroups = new LinkedHashMap<>();
        for (Packet p : packets) {
            if (isPureSyn(p) && p.getDstPort() != null) {
                String key = p.getSrcHost() + "|" + p.getDstHost() + "|" + p.getDstPort();
                synGroups.computeIfAbsent(key, k -> new ArrayList<>()).add(p);
            }
        }

        for (List<Packet> items : synGroups.values()) {
            if (items.size() >= BEACON_MIN_COUNT) {
                List<Double> deltas = new ArrayList<>();
                for (int i = 1; i < items.size(); i++) {
                    double sec = Duration.between(items.get(i - 1).getTimestamp(), items.get(i).getTimestamp()).toMillis() / 1000.0;
                    deltas.add(sec);
                }
                double avg = deltas.stream().mapToDouble(d -> d).average().orElse(0.0);
                // Chỉ xét beaconing nếu chu kỳ >= 5 giây (tránh nhầm với flood dồn dập mili-giây)
                if (avg >= 5.0) {
                    double maxDiff = deltas.stream().mapToDouble(d -> Math.abs(d - avg)).max().orElse(999.0);
                    if (maxDiff <= BEACON_MAX_JITTER) {
                        Packet first = items.get(0);
                        Alert alert = new Alert(
                                "MEDIUM", "C2_BEACONING",
                                "Nghi vấn kết nối điều khiển định kỳ (C2 Beaconing)",
                                String.format("Nguồn %s kết nối đều đặn tới %s:%d (%d lần, chu kỳ trung bình %.1f giây).",
                                        first.getSrcHost(), first.getDstHost(), first.getDstPort(), items.size(), avg),
                                buildSampleEvidence(items, 3),
                                "Cô lập máy trạm nguồn, kiểm tra tiến trình kết nối và đối chiếu IP/domain đích với threat intelligence."
                        ).withTargetInfo(first.getSrcHost(), first.getDstHost(), first.getDstPort(), items.size());
                        alerts.add(alert);
                    }
                }
            }
        }
    }

    // 11. Phát hiện MAC Flooding: nhiều địa chỉ MAC nguồn khác nhau trong cửa sổ thời gian
    private static void detectMacFlooding(List<Packet> packets, List<Alert> alerts) {
        List<Packet> macPackets = new ArrayList<>();
        Set<String> allDistinctMacs = new LinkedHashSet<>();
        Map<String, Integer> dstCounts = new HashMap<>();

        for (Packet p : packets) {
            if (p.getSrcMac() != null && !p.getSrcMac().isEmpty()) {
                macPackets.add(p);
                allDistinctMacs.add(p.getSrcMac());
                String dst = p.getDstMac() != null && !p.getDstMac().isEmpty() ? p.getDstMac() : p.getDstHost();
                if (dst != null && !dst.isEmpty()) {
                    dstCounts.merge(dst, 1, Integer::sum);
                }
            }
        }
        if (macPackets.isEmpty()) return;

        int maxDistinctInWindow = maxDistinctMacsInWindow(macPackets, WINDOW_SECONDS);
        if (maxDistinctInWindow >= MAC_FLOOD_THRESHOLD) {
            String topDst = dstCounts.entrySet().stream()
                    .max(Map.Entry.comparingByValue())
                    .map(Map.Entry::getKey)
                    .orElse("SWITCH_CAM_TABLE");
            Alert alert = new Alert(
                    "HIGH", "MAC_FLOODING",
                    "Phát hiện tấn công làm tràn bảng MAC (MAC Flooding)",
                    String.format("Phát hiện %d địa chỉ MAC nguồn khác nhau (tối đa %d MAC/%ds) trên %d gói tin, dấu hiệu làm tràn CAM table của Switch.",
                            allDistinctMacs.size(), maxDistinctInWindow, WINDOW_SECONDS, macPackets.size()),
                    buildSampleEvidence(macPackets, 3),
                    "Bật Port Security trên Switch (giới hạn số MAC tối đa mỗi cổng), dùng sticky MAC và xác thực 802.1X."
            ).withTargetInfo("MULTIPLE_MAC(" + allDistinctMacs.size() + ")", topDst, null, allDistinctMacs.size());
            alerts.add(alert);
        }
    }

    private static int maxDistinctMacsInWindow(List<Packet> sortedMacPkts, int windowSeconds) {
        int left = 0;
        int maxDistinct = 0;
        long windowMillis = windowSeconds * 1000L;
        Map<String, Integer> freq = new HashMap<>();

        for (int right = 0; right < sortedMacPkts.size(); right++) {
            String rMac = sortedMacPkts.get(right).getSrcMac();
            freq.merge(rMac, 1, Integer::sum);
            while (Duration.between(sortedMacPkts.get(left).getTimestamp(), sortedMacPkts.get(right).getTimestamp()).toMillis() > windowMillis) {
                String lMac = sortedMacPkts.get(left).getSrcMac();
                freq.computeIfPresent(lMac, (k, v) -> v <= 1 ? null : v - 1);
                left++;
            }
            if (freq.size() > maxDistinct) {
                maxDistinct = freq.size();
            }
        }
        return maxDistinct;
    }

    // Thuật toán cửa sổ trượt 2 con trỏ (Sliding Window) tối ưu O(N)
    private static int maxPacketsInWindow(List<Packet> sortedItems, int windowSeconds) {
        int left = 0;
        int maxCount = 0;
        long windowMillis = windowSeconds * 1000L;

        for (int right = 0; right < sortedItems.size(); right++) {
            while (Duration.between(sortedItems.get(left).getTimestamp(), sortedItems.get(right).getTimestamp()).toMillis() > windowMillis) {
                left++;
            }
            int currentCount = right - left + 1;
            if (currentCount > maxCount) {
                maxCount = currentCount;
            }
        }
        return maxCount;
    }

    private static boolean isAuthWebPath(String path) {
        if (path == null) return false;
        String lower = path.toLowerCase();
        return lower.contains("/login") || lower.contains("/signin")
                || lower.contains("/auth") || lower.contains("/admin");
    }

    private static List<String> buildSampleEvidence(List<Packet> items, int limit) {
        List<String> ev = new ArrayList<>();
        for (int i = 0; i < Math.min(limit, items.size()); i++) {
            Packet p = items.get(i);
            ev.add("Line " + p.getLineNo() + ": " + p.getRawLine());
        }
        return ev;
    }

    private static <T> Map<T, Integer> countBy(List<Packet> packets, java.util.function.Function<Packet, T> extractor) {
        Map<T, Integer> counts = new HashMap<>();
        for (Packet p : packets) {
            T key = extractor.apply(p);
            if (key != null) {
                counts.merge(key, 1, Integer::sum);
            }
        }
        return counts;
    }

    private static <K> Map<K, Integer> sortByValueDesc(Map<K, Integer> map) {
        var list = new ArrayList<>(map.entrySet());
        list.sort((a, b) -> b.getValue().compareTo(a.getValue()));
        Map<K, Integer> result = new LinkedHashMap<>();
        for (var e : list) {
            result.put(e.getKey(), e.getValue());
        }
        return result;
    }
}