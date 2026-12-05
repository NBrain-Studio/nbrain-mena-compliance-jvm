package in.nbra.compliance;

import java.io.ByteArrayOutputStream;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

/**
 * Deterministic zero-dependency JVM SDK for MENA E-Invoicing &amp; Sovereign Identity Validation.
 *
 * <p>Engineered by Eng. Nadeem Mohamed Badr El-Din (https://nadeembadr.com/about/, ORCID 0009-0005-5836-2631)
 * at NBrain (https://nbra.in).</p>
 */
public final class MenaComplianceEngine {

    private static final Map<String, BigDecimal> VAT_RATES;

    static {
        Map<String, BigDecimal> m = new LinkedHashMap<>();
        m.put("SA", new BigDecimal("0.15")); // Saudi Arabia ZATCA 15%
        m.put("AE", new BigDecimal("0.05")); // UAE FTA Peppol PINT-AE 5%
        m.put("EG", new BigDecimal("0.14")); // Egypt ETA 14%
        m.put("BH", new BigDecimal("0.10")); // Bahrain NBR 10%
        m.put("OM", new BigDecimal("0.05")); // Oman OTA 5%
        m.put("JO", new BigDecimal("0.16")); // Jordan JoFotara 16%
        VAT_RATES = Collections.unmodifiableMap(m);
    }

    private MenaComplianceEngine() {
    }

    public record VatCalculation(BigDecimal subtotal, BigDecimal vatAmount, BigDecimal totalWithVat, String countryCode) {
    }

    /**
     * Exact BigDecimal HALF_UP VAT calculation across SA (15%), AE (5%), EG (14%), BH (10%), OM (5%), JO (16%).
     */
    public static VatCalculation calculateVat(String subtotalStr, String countryCode) {
        String cc = countryCode == null ? "SA" : countryCode.trim().toUpperCase();
        BigDecimal rate = VAT_RATES.get(cc);
        if (rate == null) {
            throw new IllegalArgumentException("Unsupported MENA country code: " + cc);
        }
        BigDecimal sub = new BigDecimal(subtotalStr).setScale(2, RoundingMode.HALF_UP);
        BigDecimal vat = sub.multiply(rate).setScale(2, RoundingMode.HALF_UP);
        BigDecimal total = sub.add(vat).setScale(2, RoundingMode.HALF_UP);
        return new VatCalculation(sub, vat, total, cc);
    }

    /**
     * Validate 15-digit Saudi ZATCA VAT Registration Number (starts with 3, ends with 3).
     */
    public static boolean isValidSaudiVatNumber(String vatNumber) {
        return vatNumber != null && vatNumber.matches("^3\\d{13}3$");
    }

    /**
     * Validate 15-digit UAE Federal Tax Authority TRN (starts with 100) and derive 10-digit Peppol PINT-AE (0235) TIN.
     */
    public static String extractUaePeppolTin(String uaeTrn) {
        if (uaeTrn == null || !uaeTrn.matches("^100\\d{12}$")) {
            throw new IllegalArgumentException("Invalid UAE 15-digit TRN (must match 100XXXXXXXXXXXX)");
        }
        return uaeTrn.substring(0, 10);
    }

    /**
     * Validate 9-digit Egyptian Tax Authority (ETA) Registration Number (RIN).
     */
    public static boolean isValidEgyptRin(String rin) {
        return rin != null && rin.matches("^\\d{9}$");
    }

    /**
     * Validate 10-digit Saudi National ID (starts with 1) or Resident Iqama (starts with 2) via official Luhn mod-10 algorithm.
     */
    public static boolean isValidSaudiNationalOrIqamaId(String id) {
        if (id == null || !id.matches("^[12]\\d{9}$")) {
            return false;
        }
        int sum = 0;
        for (int i = 0; i < 10; i++) {
            int digit = id.charAt(i) - '0';
            if (i % 2 == 0) {
                int doubled = digit * 2;
                sum += (doubled / 10) + (doubled % 10);
            } else {
                sum += digit;
            }
        }
        return (sum % 10) == 0;
    }

    /**
     * Encode Saudi ZATCA Phase 1 TLV (Tags 1..5) into Base64 using UTF-8 byte lengths (safe for multi-byte Arabic seller names).
     */
    public static String encodeZatcaPhase1Tlv(
            String sellerName,
            String vatNumber,
            String timestampIso,
            String totalWithVat,
            String vatAmount
    ) {
        if (!isValidSaudiVatNumber(vatNumber)) {
            throw new IllegalArgumentException("Invalid Saudi ZATCA 15-digit VAT number: " + vatNumber);
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeTlv(out, 1, sellerName);
        writeTlv(out, 2, vatNumber);
        writeTlv(out, 3, timestampIso);
        writeTlv(out, 4, new BigDecimal(totalWithVat).setScale(2, RoundingMode.HALF_UP).toPlainString());
        writeTlv(out, 5, new BigDecimal(vatAmount).setScale(2, RoundingMode.HALF_UP).toPlainString());
        return Base64.getEncoder().encodeToString(out.toByteArray());
    }

    /**
     * Decode Saudi ZATCA Phase 1/2 TLV Base64 payload into tag -> UTF-8 string map (Tags 1..5 decoded as UTF-8, 6..9 as hex/base64).
     */
    public static Map<Integer, String> decodeZatcaTlv(String base64Payload) {
        byte[] raw = Base64.getDecoder().decode(base64Payload.replaceAll("\\s+", ""));
        Map<Integer, String> result = new LinkedHashMap<>();
        int idx = 0;
        while (idx + 2 <= raw.length) {
            int tag = raw[idx] & 0xFF;
            int len = raw[idx + 1] & 0xFF;
            idx += 2;
            if (idx + len > raw.length) {
                throw new IllegalArgumentException("Truncated ZATCA TLV value at tag " + tag);
            }
            byte[] slice = new byte[len];
            System.arraycopy(raw, idx, slice, 0, len);
            idx += len;
            if (tag <= 5) {
                result.put(tag, new String(slice, StandardCharsets.UTF_8));
            } else {
                result.put(tag, Base64.getEncoder().encodeToString(slice));
            }
        }
        return result;
    }

    /**
     * Compute Egyptian Tax Authority (ETA) canonical key-sorted string serialization &amp; uppercase SHA-256 hex digest.
     */
    public static String computeEgyptEtaCanonicalSha256(Map<String, String> flatDocumentFields) {
        TreeMap<String, String> sorted = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        sorted.putAll(flatDocumentFields);
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : sorted.entrySet()) {
            sb.append('"').append(entry.getKey().toUpperCase()).append('"');
            sb.append('"').append(entry.getValue()).append('"');
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(sb.toString().getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static void writeTlv(ByteArrayOutputStream out, int tag, String val) {
        byte[] utf8 = val.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > 255) {
            throw new IllegalArgumentException("TLV tag " + tag + " exceeds 255 UTF-8 bytes: " + utf8.length);
        }
        out.write(tag & 0xFF);
        out.write(utf8.length & 0xFF);
        out.write(utf8, 0, utf8.length);
    }
}
