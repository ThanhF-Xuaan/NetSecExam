// Tạo & đọc chuỗi JSON không cần thư viện ngoài

package netsec.exam;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class JsonHelper {

    public static String escape(String text) {
        if (text == null) return "";
        return text.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }

    /**
     * Tạo chuỗi JSON phẳng từ Map<String, Object>
     * Giá trị String được bọc trong dấu nháy kép; Number/Boolean giữ nguyên.
     */
    public static String toJsonObject(Map<String, Object> fields) {
        StringBuilder sb = new StringBuilder("{");
        int i = 0;
        for (Map.Entry<String, Object> entry : fields.entrySet()) {
            if (i > 0) sb.append(", ");
            sb.append("\"").append(escape(entry.getKey())).append("\": ");
            Object val = entry.getValue();
            if (val == null) {
                sb.append("null");
            } else if (val instanceof Number || val instanceof Boolean) {
                sb.append(val);
            } else {
                sb.append("\"").append(escape(String.valueOf(val))).append("\"");
            }
            i++;
        }
        sb.append("}");
        return sb.toString();
    }

    /**
     * Trích nhanh giá trị String của 1 key từ chuỗi JSON server trả về
     */
    public static String extractStringValue(String json, String key) {
        if (json == null || key == null) return null;
        Pattern p = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
        Matcher m = p.matcher(json);
        if (m.find()) {
            return m.group(1)
                    .replace("\\n", "\n")
                    .replace("\\r", "\r")
                    .replace("\\t", "\t")
                    .replace("\\\"", "\"")
                    .replace("\\\\", "\\");
        }
        return null;
    }

    public static void main(String[] args) {
        Map<String, Object> reg = new LinkedHashMap<>();
        reg.put("name", "HO_TEN_CUA_BAN");
        reg.put("student_id", "MSV_CUA_BAN");
        String json = toJsonObject(reg);
        System.out.println("JSON mẫu: " + json);
        System.out.println("Đọc lại name: " + extractStringValue(json, "name"));
    }
}