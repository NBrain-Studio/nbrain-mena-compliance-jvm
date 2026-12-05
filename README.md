# NBrain MENA E-Invoicing & Sovereign Compliance JVM SDK (`Java 17+` / `Kotlin` / `Spring Boot`)

[![JitPack](https://jitpack.io/v/NBrain-Studio/nbrain-mena-compliance-jvm.svg)](https://jitpack.io/#NBrain-Studio/nbrain-mena-compliance-jvm)

Zero-dependency **Java 17+ / Kotlin / Spring Boot** library engineered for **Saudi banks (`SAMA`), hospital middleware (`NPHIES`), enterprise ERPs, and Egyptian/Gulf tax platforms** by **Eng. Nadeem Mohamed Badr El-Din** ([nadeembadr.com](https://nadeembadr.com/about/) · ORCID [`0009-0005-5836-2631`](https://orcid.org/0009-0005-5836-2631)) at **NBrain** ([nbra.in](https://nbra.in/)).

## Features
- **Saudi ZATCA Phase 1 & 2 (`15% SAR`)**: UTF-8 byte-safe Arabic TLV QR encoder/decoder (`Tags 1–9`) + 15-digit VAT validation (`3XXXXXXXXXXXXX3`).
- **UAE FTA Peppol PINT-AE (`5% AED`, Scheme `0235`)**: 15-digit TRN validation & 10-digit Peppol TIN extraction.
- **Egypt ETA (`14% EGP`)**: 9-digit RIN validation + canonical key-sorted SHA-256 document hashing.
- **Bahrain NBR (`10% BHD`), Oman OTA (`5% OMR`), Jordan JoFotara (`16% JOD`)**: Exact `BigDecimal` (`RoundingMode.HALF_UP`) calculations.
- **Saudi National ID & Iqama (`10-digit Luhn`)**: Deterministic checksum verification for banking & NPHIES FHIR integrations.
- **Supply-Chain Attested**: Signed via keyless **Sigstore OIDC (`SLSA v1.0`)** on GitHub Actions.

## Install via JitPack (Maven / Gradle)

### Gradle (`build.gradle.kts`)
```kotlin
repositories {
    mavenCentral()
    maven { url = uri("https://jitpack.io") }
}

dependencies {
    implementation("com.github.NBrain-Studio:nbrain-mena-compliance-jvm:v1.0.0")
}
```

### Maven (`pom.xml`)
```xml
<repositories>
    <repository>
        <id>jitpack.io</id>
        <url>https://jitpack.io</url>
    </repository>
</repositories>

<dependency>
    <groupId>com.github.NBrain-Studio</groupId>
    <artifactId>nbrain-mena-compliance-jvm</artifactId>
    <version>v1.0.0</version>
</dependency>
```
