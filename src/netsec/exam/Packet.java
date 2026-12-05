// Lớp mô hình 1 dòng log đã bóc tách
package netsec.exam;

import java.time.LocalDateTime;

//Lưu trọn vẹn các trường cần thiết khi phân tích dòng log
// (timestamp, IP version, nguồn, cổng nguồn, đích, cổng đích, cờ TCP, độ dài payload và chi tiết protocol)
public class Packet {
    private int lineNo;
    private LocalDateTime timestamp;
    private String ipVersion;      // "IP", "IP6", "ARP", hoặc tên protocol nếu dạng bảng
    private String srcHost;
    private Integer srcPort;       // Dùng Integer (cho phép null với gói ICMP/ARP)
    private String dstHost;
    private Integer dstPort;       // Dùng Integer (cho phép null với gói ICMP/ARP)
    private String protocol;       // "TCP", "UDP", "ICMP", "HTTP", "DNS"...
    private String flags;          // Ví dụ: "S", "S.", ".", "P.", "R", "F."
    private Integer length;        // Kích thước payload (byte)
    private String detail;         // Phần mô tả chi tiết phía sau dấu ':'
    private String rawLine;        // Lưu dòng gốc để đối chiếu bằng chứng

    // Các trường mở rộng cho DNS / HTTP (tùy chọn)
    private String dnsQuery;
    private String dnsAnswer;
    private String httpMethod;
    private String httpPath;
    private String httpVersion;
    private String httpStatus;
    private String srcMac;
    private String dstMac;

    public Packet(int lineNo, LocalDateTime timestamp, String ipVersion,
                  String srcHost, Integer srcPort, String dstHost, Integer dstPort,
                  String protocol, String flags, Integer length,
                  String detail, String rawLine) {
        this.lineNo = lineNo;
        this.timestamp = timestamp;
        this.ipVersion = ipVersion;
        this.srcHost = srcHost;
        this.srcPort = srcPort;
        this.dstHost = dstHost;
        this.dstPort = dstPort;
        this.protocol = protocol;
        this.flags = flags == null ? "" : flags;
        this.length = length;
        this.detail = detail == null ? "" : detail;
        this.rawLine = rawLine;
    }

    public int getLineNo() { return lineNo; }
    public LocalDateTime getTimestamp() { return timestamp; }
    public String getIpVersion() { return ipVersion; }
    public String getSrcHost() { return srcHost; }
    public Integer getSrcPort() { return srcPort; }
    public String getDstHost() { return dstHost; }
    public Integer getDstPort() { return dstPort; }
    public String getProtocol() { return protocol; }
    public String getFlags() { return flags; }
    public Integer getLength() { return length; }
    public String getDetail() { return detail; }
    public String getRawLine() { return rawLine; }

    public String getDnsQuery() { return dnsQuery; }
    public void setDnsQuery(String dnsQuery) { this.dnsQuery = dnsQuery; }
    public String getDnsAnswer() { return dnsAnswer; }
    public void setDnsAnswer(String dnsAnswer) { this.dnsAnswer = dnsAnswer; }
    public String getHttpMethod() { return httpMethod; }
    public void setHttpMethod(String httpMethod) { this.httpMethod = httpMethod; }
    public String getHttpPath() { return httpPath; }
    public void setHttpPath(String httpPath) { this.httpPath = httpPath; }
    public String getHttpVersion() { return httpVersion; }
    public void setHttpVersion(String httpVersion) { this.httpVersion = httpVersion; }
    public String getHttpStatus() { return httpStatus; }
    public void setHttpStatus(String httpStatus) { this.httpStatus = httpStatus; }
    public String getSrcMac() { return srcMac; }
    public void setSrcMac(String srcMac) { this.srcMac = srcMac; }
    public String getDstMac() { return dstMac; }
    public void setDstMac(String dstMac) { this.dstMac = dstMac; }

    @Override
    public String toString() {
        return String.format("[Line %d] %s | %s | %s:%s -> %s:%s | Flags=[%s] | Len=%s",
                lineNo, timestamp, protocol,
                srcHost, srcPort != null ? srcPort : "-",
                dstHost, dstPort != null ? dstPort : "-",
                flags, length != null ? length : "-");
    }
}