package in.nbra.compliance;

import java.util.LinkedHashMap;
import java.util.Map;

public final class MenaComplianceEngineTest {
    public static void main(String[] args) {
        // 1. Arabic multi-byte UTF-8 ZATCA TLV roundtrip
        String arabicSeller = "منظومة إن برين للذكاء الاصطناعي";
        String b64 = MenaComplianceEngine.encodeZatcaPhase1Tlv(
                arabicSeller, "300000000000003", "2026-12-06T00:00:00Z", "1150.00", "150.00"
        );
        Map<Integer, String> decoded = MenaComplianceEngine.decodeZatcaTlv(b64);
        assertEquals(arabicSeller, decoded.get(1), "Arabic UTF-8 seller roundtrip");
        assertEquals("300000000000003", decoded.get(2), "Saudi VAT tag 2");
        assertEquals("1150.00", decoded.get(4), "Total with VAT");

        // 2. Bahrain 10% & UAE 5% BigDecimal HALF_UP
        var bh = MenaComplianceEngine.calculateVat("250.00", "BH");
        assertEquals("25.00", bh.vatAmount().toPlainString(), "Bahrain 10% VAT");
        assertEquals("275.00", bh.totalWithVat().toPlainString(), "Bahrain total");

        String tin = MenaComplianceEngine.extractUaePeppolTin("100234567890003");
        assertEquals("1002345678", tin, "UAE PINT-AE 10-digit TIN");

        // 3. Saudi National ID Luhn validation (1000000008 -> 2+0+0+0+0+0+0+0+0+8 = 10 -> valid)
        if (!MenaComplianceEngine.isValidSaudiNationalOrIqamaId("1000000008")) {
            throw new AssertionError("Expected valid Saudi ID 1000000008");
        }
        if (MenaComplianceEngine.isValidSaudiNationalOrIqamaId("1000000009")) {
            throw new AssertionError("Expected invalid Saudi ID 1000000009");
        }

        // 4. Egypt ETA canonical SHA-256 deterministic ordering
        Map<String, String> docA = new LinkedHashMap<>();
        docA.put("totalAmount", "1140.00");
        docA.put("issuerId", "123456789");
        Map<String, String> docB = new LinkedHashMap<>();
        docB.put("issuerId", "123456789");
        docB.put("totalAmount", "1140.00");
        String hA = MenaComplianceEngine.computeEgyptEtaCanonicalSha256(docA);
        String hB = MenaComplianceEngine.computeEgyptEtaCanonicalSha256(docB);
        assertEquals(hA, hB, "Egypt ETA key-order independent canonical SHA-256");
        assertEquals(64, hA.length(), "SHA-256 hex length");

        System.out.println("ALL_JVM_TESTS_PASSED_OK: " + b64.substring(0, 24) + "...");
    }

    private static void assertEquals(Object expected, Object actual, String label) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(label + " -> expected [" + expected + "] but got [" + actual + "]");
        }
    }
}
