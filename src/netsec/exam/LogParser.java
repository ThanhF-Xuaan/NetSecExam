package netsec.exam;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class LogParser {

    // ================= [THAY ĐỔI KHI THI] NGÀY CƠ SỞ KHI LOG THIẾU NGÀY =================
    public static final String DEFAULT_BASE_DATE = "2026-09-09";
    // ====================================================================================

    // Bảng ánh xạ tên dịch vụ sang số cổng chuẩn (Edge Case 2)
    public static final Map<String, Integer> SERVICE_PORTS = new HashMap<>();
    static {
        SERVICE_PORTS.put("ftp-data", 20);
        SERVICE_PORTS.put("ftp", 21);
        SERVICE_PORTS.put("ssh", 22);
        SERVICE_PORTS.put("telnet", 23);
        SERVICE_PORTS.put("smtp", 25);
        SERVICE_PORTS.put("domain", 53);
        SERVICE_PORTS.put("dns", 53);
        SERVICE_PORTS.put("bootps", 67);
        SERVICE_PORTS.put("bootpc", 68);
        SERVICE_PORTS.put("http", 80);
        SERVICE_PORTS.put("pop3", 110);
        SERVICE_PORTS.put("imap", 143);
        SERVICE_PORTS.put("https", 443);
        SERVICE_PORTS.put("smtps", 465);
        SERVICE_PORTS.put("submission", 587);
        SERVICE_PORTS.put("imaps", 993);
        SERVICE_PORTS.put("pop3s", 995);
        SERVICE_PORTS.put("ms-sql-s", 1433);
        SERVICE_PORTS.put("mysql", 3306);
        SERVICE_PORTS.put("ms-wbt-server", 3389);
        SERVICE_PORTS.put("rdp", 3389);
        SERVICE_PORTS.put("postgresql", 5432);
        SERVICE_PORTS.put("http-alt", 8080);
    }

    // Regex chuẩn cho dòng tcpdump (Edge Case 1: ngày tùy chọn; hỗ trợ IP, IP6, ARP)
    private static final Pattern TCPDUMP_LINE_RE = Pattern.compile(
            "^(?:(?<date>\\d{4}-\\d{2}-\\d{2})\\s+)?" +
                    "(?<time>\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?)\\s+" +
                    "(?<ipver>IP6?|ARP)\\s+" +
                    "(?<src>\\S+)\\s+>\\s+" +
                    "(?<dst>\\S+?):\\s*(?<detail>.*)$"
    );

    // Regex cho dòng tcpdump -e (có địa chỉ MAC Layer-2 ở đầu dòng)
    private static final Pattern MAC_ADDR_RE = Pattern.compile("^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$");
    private static final Pattern TCPDUMP_ETH_LINE_RE = Pattern.compile(
            "^(?:(?<date>\\d{4}-\\d{2}-\\d{2})\\s+)?" +
                    "(?<time>\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?)\\s+" +
                    "(?<srcMac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})(?:\\s+\\([^)]*\\))?\\s+>\\s+" +
                    "(?<dstMac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|Broadcast)(?:\\s+\\([^)]*\\))?,\\s*(?<rest>.*)$"
    );
    private static final Pattern INNER_IP_RE = Pattern.compile(
            "ethertype\\s+(?<ipver>IPv4|IPv6)\\s*(?:\\([^)]*\\))?[^:]*:\\s*(?<src>\\S+)\\s+>\\s+(?<dst>\\S+?):\\s*(?<detail>.*)$"
    );
    private static final Pattern TCPDUMP_ARP_LINE_RE = Pattern.compile(
            "^(?:(?<date>\\d{4}-\\d{2}-\\d{2})\\s+)?(?<time>\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?)\\s+ARP,\\s*(?<detail>.*)$"
    );
    private static final Pattern ARP_WHO_HAS_RE = Pattern.compile("who-has\\s+(\\S+)\\s+tell\\s+(\\S+?)(?:,|$)");
    private static final Pattern ARP_REPLY_RE = Pattern.compile("Reply\\s+(\\S+)\\s+is-at\\s+((?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})");

    // Regex cho định dạng bảng CSV/TSV xuất từ Wireshark (Edge Case 7)
    // VD: 47,3.144521,198.51.100.23,192.0.2.1,TCP,42584->443 [SYN] Seq=0 Win=5792 Len=120
    private static final Pattern TABULAR_LINE_RE = Pattern.compile(
            "^(?<no>\\d+)[,\\t]+(?<time>\\d+(?:\\.\\d+)?)[,\\t]+(?<src>[^,\\t]+)[,\\t]+(?<dst>[^,\\t]+)[,\\t]+(?<proto>[^,\\t]+)[,\\t]+(?<info>.*)$"
    );

    // Các regex trích xuất chi tiết bên trong detail
    private static final Pattern TCPDUMP_FLAG_RE = Pattern.compile("Flags\\s+\\[([^\\]]+)\\]");
    private static final Pattern IPV4_BARE_RE = Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");
    private static final Pattern WIRESHARK_FLAG_RE = Pattern.compile(
            "\\[(SYN(?:,\\s*ACK)?|ACK|PSH(?:,\\s*ACK)?|FIN(?:,\\s*ACK)?|RST(?:,\\s*ACK)?|URG)(?:\\]|\\b)"
    );
    private static final Pattern LENGTH_RE = Pattern.compile("(?:length|Len=)\\s*(\\d+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern DNS_PAREN_LEN_RE = Pattern.compile("\\((\\d+)\\)\\s*$");
    private static final Pattern ARROW_PORT_RE = Pattern.compile("(\\d+)\\s*->\\s*(\\d+)");
    private static final Pattern DNS_QUERY_RE = Pattern.compile("(?:A|AAAA|CNAME|MX|TXT|PTR|NS)\\?\\s+([a-zA-Z0-9.-]+)");
    private static final Pattern DNS_ANSWER_RE = Pattern.compile("\\s(?:A|AAAA)\\s+((?:\\d{1,3}\\.){3}\\d{1,3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+)");
    private static final Pattern HTTP_RE = Pattern.compile("(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\\s+(\\S+)\\s+(HTTP/\\d(?:\\.\\d)?)");
    private static final Pattern HTTP_RESP_RE = Pattern.compile("(HTTP/\\d(?:\\.\\d)?\\s+\\d{3}\\b[^\\r\\n]*)");

    public static class ParseResult {
        public final List<Packet> packets;
        public final List<Integer> ignoredLines;

        public ParseResult(List<Packet> packets, List<Integer> ignoredLines) {
            this.packets = packets;
            this.ignoredLines = ignoredLines;
        }
    }

    public static class Endpoint {
        public final String host;
        public final Integer port;

        public Endpoint(String host, Integer port) {
            this.host = host;
            this.port = port;
        }
    }

    // Chuẩn hóa token cổng sang số nguyên 0..65535 (Edge Case 2)
    public static Integer portFromToken(String token) {
        if (token == null || token.isEmpty()) return null;
        String clean = token.toLowerCase().replaceAll(":+$", "");
        if (clean.matches("\\d+")) {
            try {
                int val = Integer.parseInt(clean);
                return (val >= 0 && val <= 65535) ? val : null;
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return SERVICE_PORTS.get(clean);
    }

    public static boolean isBareIpv4(String ep) {
        Matcher m = IPV4_BARE_RE.matcher(ep);
        if (!m.matches()) return false;
        for (int i = 1; i <= 4; i++) {
            int octet = Integer.parseInt(m.group(i));
            if (octet < 0 || octet > 255) return false;
        }
        return true;
    }

    public static Endpoint splitEndpoint(String rawEndpoint) {
        if (rawEndpoint == null) return new Endpoint("", null);
        String ep = rawEndpoint.replaceAll(":+$", "");
        if (isBareIpv4(ep) || !ep.contains(".")) {
            return new Endpoint(ep, null);
        }
        int lastDot = ep.lastIndexOf('.');
        String hostPart = ep.substring(0, lastDot);
        String tokenPart = ep.substring(lastDot + 1);
        Integer port = portFromToken(tokenPart);
        if (port != null) {
            return new Endpoint(hostPart, port);
        }
        return new Endpoint(ep, null);
    }

    public static LocalDateTime parseTimestamp(String dateText, String timeText, String baseDate) {
        String datePart = (dateText != null && !dateText.isEmpty()) ? dateText : baseDate;
        // Chuẩn hóa phần thập phân giây về 6 hoặc 9 chữ số để LocalDateTime parse không lỗi
        String normTime = timeText;
        if (timeText.contains(".")) {
            String[] parts = timeText.split("\\.");
            String frac = parts[1];
            if (frac.length() > 9) frac = frac.substring(0, 9);
            normTime = parts[0] + "." + frac;
        }
        return LocalDateTime.parse(datePart + "T" + normTime, DateTimeFormatter.ISO_LOCAL_DATE_TIME);
    }

    // Chuẩn hóa cờ TCP về ký hiệu thống nhất: S, S., ., P., R, F., U (Edge Case 6)
    public static String normalizeFlags(String detail) {
        Matcher m1 = TCPDUMP_FLAG_RE.matcher(detail);
        if (m1.find()) {
            return m1.group(1).trim();
        }
        Matcher m2 = WIRESHARK_FLAG_RE.matcher(detail);
        if (m2.find()) {
            String wf = m2.group(1).replaceAll("\\s+", "");
            switch (wf) {
                case "SYN": return "S";
                case "SYN,ACK": return "S.";
                case "ACK": return ".";
                case "PSH,ACK": return "P.";
                case "PSH": return "P";
                case "FIN,ACK": return "F.";
                case "FIN": return "F";
                case "RST,ACK": return "R.";
                case "RST": return "R";
                case "URG": return "U";
                default: return wf;
            }
        }
        return "";
    }

    public static Packet parseLine(String rawLine, int lineNo, String baseDate) {
        String line = rawLine.trim();

        // 1. Thử khớp định dạng tcpdump chuẩn
        Matcher m = TCPDUMP_LINE_RE.matcher(line);
        if (m.matches()) {
            try {
                LocalDateTime ts = parseTimestamp(m.group("date"), m.group("time"), baseDate);
                return buildTcpdumpPacket(lineNo, ts, m.group("ipver"), m.group("src"), m.group("dst"),
                        m.group("detail"), rawLine, null, null);
            } catch (Exception e) {
                return null;
            }
        }

        // 1b. Thử khớp định dạng tcpdump -e (Layer-2 Ethernet MAC header)
        Matcher em = TCPDUMP_ETH_LINE_RE.matcher(line);
        if (em.matches()) {
            try {
                LocalDateTime ts = parseTimestamp(em.group("date"), em.group("time"), baseDate);
                String srcMac = em.group("srcMac").toLowerCase();
                String rawDstMac = em.group("dstMac");
                String dstMac = "Broadcast".equalsIgnoreCase(rawDstMac) ? "ff:ff:ff:ff:ff:ff" : rawDstMac.toLowerCase();
                String rest = em.group("rest");

                Matcher inner = INNER_IP_RE.matcher(rest);
                if (inner.find()) {
                    String ipver = "IPv6".equalsIgnoreCase(inner.group("ipver")) ? "IP6" : "IP";
                    return buildTcpdumpPacket(lineNo, ts, ipver, inner.group("src"), inner.group("dst"),
                            inner.group("detail"), rawLine, srcMac, dstMac);
                }

                String proto = rest.toUpperCase().contains("ARP") ? "ARP" : "ETH";
                Integer length = extractLength(rest);
                Packet pkt = new Packet(lineNo, ts, "ETH", srcMac, null, dstMac, null,
                        proto, "", length, rest, rawLine);
                pkt.setSrcMac(srcMac);
                pkt.setDstMac(dstMac);
                return pkt;
            } catch (Exception e) {
                return null;
            }
        }

        // 1c. Thử khớp định dạng ARP chuẩn của tcpdump (ARP, Request who-has / Reply is-at)
        Matcher am = TCPDUMP_ARP_LINE_RE.matcher(line);
        if (am.matches()) {
            try {
                LocalDateTime ts = parseTimestamp(am.group("date"), am.group("time"), baseDate);
                String detail = am.group("detail");
                String srcHost = "ARP";
                String dstHost = "Broadcast";
                String srcMac = null;

                Matcher wm = ARP_WHO_HAS_RE.matcher(detail);
                Matcher rm = ARP_REPLY_RE.matcher(detail);
                if (wm.find()) {
                    dstHost = wm.group(1);
                    srcHost = wm.group(2);
                } else if (rm.find()) {
                    srcHost = rm.group(1);
                    srcMac = rm.group(2).toLowerCase();
                }

                Packet pkt = new Packet(lineNo, ts, "ARP", srcHost, null, dstHost, null,
                        "ARP", "", extractLength(detail), detail, rawLine);
                if (srcMac != null) pkt.setSrcMac(srcMac);
                return pkt;
            } catch (Exception e) {
                return null;
            }
        }

        // 2. Thử khớp định dạng bảng CSV/TSV (Edge Case 7)
        Matcher tm = TABULAR_LINE_RE.matcher(line);
        if (tm.matches()) {
            try {
                double relSeconds = Double.parseDouble(tm.group("time").trim());
                long nanos = (long) (relSeconds * 1_000_000_000L);
                LocalDateTime ts = LocalDate.parse(baseDate).atStartOfDay().plusNanos(nanos);

                String srcHost = tm.group("src").trim();
                String dstHost = tm.group("dst").trim();
                String proto = tm.group("proto").trim().toUpperCase();
                String info = tm.group("info").trim();

                Integer srcPort = null;
                Integer dstPort = null;
                Matcher pm = ARROW_PORT_RE.matcher(info);
                if (pm.find()) {
                    srcPort = Integer.parseInt(pm.group(1));
                    dstPort = Integer.parseInt(pm.group(2));
                } else if ("HTTP".equals(proto)) {
                    dstPort = 80;
                }

                String flags = normalizeFlags(info);
                Integer length = extractLength(info);

                Packet pkt = new Packet(lineNo, ts, "IP", srcHost, srcPort, dstHost, dstPort,
                        proto, flags, length, info, rawLine);
                if (MAC_ADDR_RE.matcher(srcHost).matches()) pkt.setSrcMac(srcHost.toLowerCase());
                if (MAC_ADDR_RE.matcher(dstHost).matches()) pkt.setDstMac(dstHost.toLowerCase());
                enrichDnsAndHttp(pkt, info);
                return pkt;
            } catch (Exception e) {
                return null;
            }
        }

        return null;
    }

    private static Packet buildTcpdumpPacket(int lineNo, LocalDateTime ts, String ipver,
                                             String srcRaw, String dstRaw, String detail, String rawLine,
                                             String srcMac, String dstMac) {
        Endpoint src = splitEndpoint(srcRaw);
        Endpoint dst = splitEndpoint(dstRaw);
        String flags = normalizeFlags(detail);
        String protocol = detectProtocol(ipver, detail, flags, src.port, dst.port);

        Integer length = extractLength(detail);
        if (length == null && "DNS".equals(protocol)) {
            Matcher dnsLenM = DNS_PAREN_LEN_RE.matcher(detail);
            if (dnsLenM.find()) {
                length = Integer.parseInt(dnsLenM.group(1));
            }
        }

        Packet pkt = new Packet(lineNo, ts, ipver, src.host, src.port, dst.host, dst.port,
                protocol, flags, length, detail, rawLine);
        if (srcMac != null) pkt.setSrcMac(srcMac);
        if (dstMac != null) pkt.setDstMac(dstMac);
        enrichDnsAndHttp(pkt, detail);
        return pkt;
    }

    private static Integer extractLength(String text) {
        Matcher lenM = LENGTH_RE.matcher(text);
        return lenM.find() ? Integer.parseInt(lenM.group(1)) : null;
    }

    private static String detectProtocol(String ipver, String detail, String flags, Integer srcPort, Integer dstPort) {
        if ("ARP".equalsIgnoreCase(ipver)) return "ARP";
        String upper = detail.toUpperCase();
        if (upper.contains("ICMP")) return "ICMP";
        if (upper.contains("HTTP")) return "HTTP";
        if ((srcPort != null && srcPort == 53) || (dstPort != null && dstPort == 53) || upper.contains("A?")) return "DNS";
        if (!flags.isEmpty() || upper.contains("SEQ ") || upper.contains("ACK ")) return "TCP";
        if (upper.startsWith("UDP")) return "UDP";
        return ipver;
    }

    private static void enrichDnsAndHttp(Packet pkt, String detail) {
        Matcher dq = DNS_QUERY_RE.matcher(detail);
        if (dq.find()) {
            String q = dq.group(1).replaceAll("\\.+$", "");
            pkt.setDnsQuery(q);
        }

        boolean isDnsPacket = "DNS".equalsIgnoreCase(pkt.getProtocol())
                || (pkt.getSrcPort() != null && pkt.getSrcPort() == 53)
                || (pkt.getDstPort() != null && pkt.getDstPort() == 53)
                || pkt.getDnsQuery() != null;
        if (isDnsPacket) {
            Matcher da = DNS_ANSWER_RE.matcher(detail);
            java.util.Set<String> answers = new java.util.LinkedHashSet<>();
            while (da.find()) {
                answers.add(da.group(1));
            }
            if (!answers.isEmpty()) {
                pkt.setDnsAnswer(String.join(", ", answers));
            }
        }

        Matcher hm = HTTP_RE.matcher(detail);
        if (hm.find()) {
            pkt.setHttpMethod(hm.group(1));
            pkt.setHttpPath(hm.group(2));
            pkt.setHttpVersion(hm.group(3));
        } else {
            Matcher hr = HTTP_RESP_RE.matcher(detail);
            if (hr.find()) {
                pkt.setHttpStatus(hr.group(1).trim());
            }
        }
    }

    public static ParseResult readPackets(Path logPath, String baseDate) throws IOException {
        List<Packet> packets = new ArrayList<>();
        List<Integer> ignoredLines = new ArrayList<>();

        List<String> lines = Files.readAllLines(logPath, StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
            int lineNo = i + 1;
            String raw = lines.get(i);
            String trimmed = raw.trim();

            // Bỏ qua dòng trống và dòng comment '#' (Edge Case 5)
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }

            Packet pkt = parseLine(raw, lineNo, baseDate);
            if (pkt != null) {
                packets.add(pkt);
            } else {
                ignoredLines.add(lineNo);
            }
        }
        return new ParseResult(packets, ignoredLines);
    }
}