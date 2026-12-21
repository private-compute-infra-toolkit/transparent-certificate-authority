/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.google.tca.server;

import static com.google.common.truth.Truth.assertThat;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.io.BaseEncoding;
import com.google.inject.AbstractModule;
import com.google.inject.Guice;
import com.google.inject.Injector;
import com.google.inject.TypeLiteral;
import com.google.inject.util.Modules;
import com.google.mbs.adapters.DefaultSelfSignedCertificateFactory;
import com.google.mbs.domain.AttestationToken;
import com.google.mbs.domain.SelfSignedBundle;
import com.google.mbs.domain.SelfSignedBundleWithEpoch;
import com.google.mbs.domain.SelfSignedCertificate;
import com.google.mbs.domain.SelfSignedCertificateFactory;
import com.google.mbs.domain.TrustPackage;
import com.google.mbs.domain.TrustPackageProvider;
import com.google.mbs.domain.ValidityPeriod;
import com.google.protobuf.util.JsonFormat;
import com.google.tca.adapters.PolicyBucket;
import com.google.tca.adapters.sts.AwsStsAuthenticator;
import com.google.tca.domain.CallerIdentity;
import com.google.tca.domain.KeyDecoder;
import com.google.tca.domain.TimeProvider;
import com.google.tca.domain.TransparentCaService;
import com.google.tca.domain.metric.Metrics;
import com.google.tca.domain.metric.ProcessingStatus;
import com.google.tca.v1.IssueCertificateRequest;
import com.google.tca.v1.IssueCertificateResponse;
import com.google.tca.v1.TransparentCertificateAuthorityGrpc;
import com.linecorp.armeria.client.WebClient;
import com.linecorp.armeria.common.AggregatedHttpResponse;
import com.linecorp.armeria.common.HttpStatus;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Metadata;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.MetadataUtils;
import io.grpc.testing.GrpcCleanupRule;
import io.jsonwebtoken.Locator;
import io.micrometer.prometheusmetrics.PrometheusMeterRegistry;
import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.After;
import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;
import org.testcontainers.containers.localstack.LocalStackContainer;
import org.testcontainers.utility.DockerImageName;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.BucketAlreadyExistsException;
import software.amazon.awssdk.services.s3.model.BucketAlreadyOwnedByYouException;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Response;
import software.amazon.awssdk.services.s3.model.NoSuchBucketException;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Object;

/**
 * End-to-end integration test for AWS Nitro certificate issuance with real {@link
 * AwsStsAuthenticator} (against {@link MockWebServer} STS), real {@link
 * com.google.tca.attestation.aws.AwsAttestationVerifier}, the real golden Nitro hardware fixture,
 * and LocalStack S3 policies (mirroring {@link FullIntegrationTest} for Oak).
 */
@RunWith(JUnit4.class)
public class AwsFullIntegrationTest {

  private static final int ANY_PORT = 0;
  private static final String BUCKET_NAME = "aws-test-bucket";
  private static final String POLICY_PATH =
      "javatests/com/google/tca/server/testdata/policy/v2/aws_policy.textproto";
  private static final String ROLE_NAME = "krs-ec2-role-us-east-1";
  private static final String EXPECTED_SIGNED_HEADERS =
      "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-tca-audience";
  private static final DateTimeFormatter AMZ_DATE_FORMAT =
      DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
  private static final ObjectMapper MAPPER = new ObjectMapper();

  public static final LocalStackContainer localstack =
      new LocalStackContainer(DockerImageName.parse("localstack/localstack:4.14.0"))
          .withServices(LocalStackContainer.Service.S3)
          .withStartupTimeout(Duration.ofSeconds(120));

  private static S3Client s3Client;
  private static AwsGoldenRequest goldenRequest;
  private static String normalizedRoleArn;
  private static String assumedRoleArn;
  private static SelfSignedBundle rootCaBundle;

  @Rule public final GrpcCleanupRule grpcCleanup = new GrpcCleanupRule();

  private final FakeTimeProvider timeProvider = new FakeTimeProvider();
  private MockWebServer mockStsServer;
  private Injector injector;
  private TcaServer tcaServer;
  private WebClient httpClient;
  private TransparentCertificateAuthorityGrpc.TransparentCertificateAuthorityBlockingStub
      baseBlockingStub;

  @BeforeClass
  public static void setUpClass() throws Exception {
    if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
      Security.addProvider(new BouncyCastleProvider());
    }
    goldenRequest = new AwsGoldenRequest();
    normalizedRoleArn = "arn:aws:iam::" + goldenRequest.getAccountId() + ":role/" + ROLE_NAME;
    assumedRoleArn =
        "arn:aws:sts::" + goldenRequest.getAccountId() + ":assumed-role/" + ROLE_NAME + "/i-01234";
    Instant certStart = goldenRequest.getCaptureTime().minus(Duration.ofDays(30));
    SelfSignedCertificateFactory.X509CertificateAndPrivateKey certAndKey =
        new DefaultSelfSignedCertificateFactory(
                new DefaultSelfSignedCertificateFactory.CertSignatureSpec(
                    "RSA", 4096, "SHA256withRSA"),
                new X500Name("CN=Standalone CA"),
                Optional.of(
                    new GeneralNames(
                        new GeneralName(
                            GeneralName.uniformResourceIdentifier, "spiffe://tca.local.test"))),
                KeyUsage.keyCertSign)
            .generate(
                new SelfSignedCertificate(
                    1, new ValidityPeriod(certStart, certStart.plus(Duration.ofDays(365)))));
    rootCaBundle =
        new SelfSignedBundle(
            certAndKey.certificate(),
            certAndKey.privateKey(),
            AttestationToken.fromBytes(new byte[0]));
    localstack.start();
    initializeS3Client();
  }

  @AfterClass
  public static void cleanUpClass() {
    localstack.stop();
  }

  @Before
  public void setUp() throws Exception {
    mockStsServer = new MockWebServer();
    mockStsServer.start();
    createS3TestBucket();
    setupServerAndClient();
  }

  @After
  public void tearDown() throws Exception {
    if (tcaServer != null) {
      tcaServer.stop().join();
    }
    if (mockStsServer != null) {
      mockStsServer.shutdown();
    }
  }

  private void setupServerAndClient() throws Exception {
    URI stsEndpoint = mockStsServer.url("/").uri();

    injector =
        Guice.createInjector(
            Modules.override(new TransparentCaModule())
                .with(
                    new AbstractModule() {
                      @Override
                      protected void configure() {
                        bind(TimeProvider.class).toInstance(timeProvider);
                        bind(S3Client.class).toInstance(s3Client);
                        bind(String.class)
                            .annotatedWith(PolicyBucket.class)
                            .toInstance(BUCKET_NAME);
                        bind(TrustPackageProvider.class)
                            .toInstance(
                                () ->
                                    new TrustPackage(
                                        List.of(new SelfSignedBundleWithEpoch(0, rootCaBundle)),
                                        List.of()));
                        bind(new TypeLiteral<Locator<java.security.Key>>() {})
                            .annotatedWith(JwtAuth.class)
                            .toInstance(
                                header -> {
                                  throw new UnsupportedOperationException(
                                      "JWT auth not used in AWS test");
                                });
                        bind(AwsInstanceMetadata.class)
                            .toInstance(
                                AwsInstanceMetadata.builder()
                                    .setRegion(goldenRequest.getRegion())
                                    .setAccountId(goldenRequest.getAccountId())
                                    .setEnvironment("local")
                                    .setDomain("pcit.goog")
                                    .setInstanceId("local-instance")
                                    .build());
                        bind(URI.class).annotatedWith(AwsStsEndpoint.class).toInstance(stsEndpoint);
                      }
                    }));

    TransparentCertificateAuthorityGrpcHandler service =
        injector.getInstance(TransparentCertificateAuthorityGrpcHandler.class);
    TrustedCertificateAuthorityGrpcHandler legacyService =
        injector.getInstance(TrustedCertificateAuthorityGrpcHandler.class);
    AuthInterceptor authInterceptor = injector.getInstance(AuthInterceptor.class);
    PrometheusMeterRegistry meterRegistry = injector.getInstance(PrometheusMeterRegistry.class);
    TrustPackageProvider certProvider = injector.getInstance(TrustPackageProvider.class);

    tcaServer =
        new TcaServer(
            ANY_PORT, service, legacyService, authInterceptor, meterRegistry, certProvider);
    tcaServer.start().join();

    httpClient = WebClient.of("http://127.0.0.1:" + tcaServer.port());

    ManagedChannel channel =
        grpcCleanup.register(
            ManagedChannelBuilder.forAddress("localhost", tcaServer.port()).usePlaintext().build());
    baseBlockingStub = TransparentCertificateAuthorityGrpc.newBlockingStub(channel);
  }

  private TransparentCertificateAuthorityGrpc.TransparentCertificateAuthorityBlockingStub
      withAwsStsAuthForCsr(byte[] csrBytes, Instant now) throws Exception {
    Metadata metadata = new Metadata();
    metadata.put(
        Metadata.Key.of("Authorization", Metadata.ASCII_STRING_MARSHALLER),
        buildAwsStsAuthHeader(csrBytes, now));
    return baseBlockingStub.withInterceptors(MetadataUtils.newAttachHeadersInterceptor(metadata));
  }

  private String buildAwsStsAuthHeader(byte[] csrBytes, Instant now) throws Exception {
    String audience = audienceForCsr(csrBytes);
    String amzDate = AMZ_DATE_FORMAT.format(now);
    String dateStamp = amzDate.substring(0, 8);
    String sigV4Auth =
        "AWS4-HMAC-SHA256 Credential=ASIA1234567890/"
            + dateStamp
            + "/"
            + goldenRequest.getRegion()
            + "/sts/aws4_request, SignedHeaders="
            + EXPECTED_SIGNED_HEADERS
            + ", Signature="
            + "b".repeat(64);
    Map<String, String> proof = new LinkedHashMap<>();
    proof.put("authorization", sigV4Auth);
    proof.put("x-amz-date", amzDate);
    proof.put("x-amz-security-token", "test-session-token");
    proof.put("x-tca-audience", audience);
    String encoded =
        Base64.getEncoder()
            .encodeToString(MAPPER.writeValueAsString(proof).getBytes(StandardCharsets.UTF_8));
    return AwsStsAuthenticator.AUTH_SCHEME_PREFIX + encoded;
  }

  private PublicKey extractCsrPublicKey(byte[] csrBytes) throws Exception {
    PKCS10CertificationRequest csr = new PKCS10CertificationRequest(csrBytes);
    return injector
        .getInstance(KeyDecoder.class)
        .decodeRawPublicKey(csr.getSubjectPublicKeyInfo().getEncoded());
  }

  private String audienceForCsr(byte[] csrBytes) throws Exception {
    PublicKey csrPublicKey = extractCsrPublicKey(csrBytes);
    byte[] hash = MessageDigest.getInstance("SHA-256").digest(csrPublicKey.getEncoded());
    String digest = BaseEncoding.base16().lowerCase().encode(hash);
    return "https://tca.local.test/v1/certificates:issue?pubkey_sha256=" + digest;
  }

  private void assertValidStsRequest(byte[] csrBytes) throws Exception {
    RecordedRequest stsReq = mockStsServer.takeRequest(1, TimeUnit.SECONDS);
    assertThat(stsReq).isNotNull();
    assertThat(stsReq.getMethod()).isEqualTo("POST");
    assertThat(stsReq.getPath()).isEqualTo("/");
    assertThat(stsReq.getBody().readUtf8())
        .isEqualTo("Action=GetCallerIdentity&Version=2011-06-15");
    assertThat(stsReq.getHeader("x-tca-audience")).isEqualTo(audienceForCsr(csrBytes));
    assertThat(stsReq.getHeader("X-Amz-Content-Sha256")).isNotEmpty();
    assertThat(mockStsServer.getRequestCount()).isEqualTo(1);
  }

  private static void initializeS3Client() {
    s3Client =
        S3Client.builder()
            .endpointOverride(localstack.getEndpointOverride(LocalStackContainer.Service.S3))
            .credentialsProvider(
                StaticCredentialsProvider.create(
                    AwsBasicCredentials.create(
                        localstack.getAccessKey(), localstack.getSecretKey())))
            .forcePathStyle(true)
            .region(Region.of(localstack.getRegion()))
            .build();
  }

  private void createS3TestBucket() {
    try {
      ListObjectsV2Response listRes =
          s3Client.listObjectsV2(ListObjectsV2Request.builder().bucket(BUCKET_NAME).build());
      for (S3Object s3Object : listRes.contents()) {
        s3Client.deleteObject(
            DeleteObjectRequest.builder().bucket(BUCKET_NAME).key(s3Object.key()).build());
      }
    } catch (NoSuchBucketException e) {
      // Bucket does not exist on the first run.
    }
    try {
      s3Client.createBucket(b -> b.bucket(BUCKET_NAME));
    } catch (BucketAlreadyOwnedByYouException | BucketAlreadyExistsException e) {
      // Bucket exists on following runs.
    }
  }

  @Test
  public void issueCertificate_overHttpJson_succeeds() throws Exception {
    uploadPolicyToS3(
        AwsStsAuthenticator.AWS_STS_ISSUER,
        normalizedRoleArn,
        goldenRequest.getPcr0Hex(),
        goldenRequest.getAccountId(),
        goldenRequest.getRegion());
    Instant testTime = goldenRequest.getCaptureTime().truncatedTo(ChronoUnit.SECONDS);
    timeProvider.setNow(testTime);
    mockStsServer.enqueue(stsOkResponse(goldenRequest.getAccountId(), assumedRoleArn));

    IssueCertificateRequest request = goldenRequest.getRequestBody();
    byte[] csrBytes = request.getCertificateSigningRequest().toByteArray();
    String jsonBody = JsonFormat.printer().print(request);
    String authHeader = buildAwsStsAuthHeader(csrBytes, testTime);

    HttpClient rawHttpClient =
        HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    HttpRequest httpRequest =
        HttpRequest.newBuilder(
                URI.create("http://localhost:" + tcaServer.port() + "/v1/certificates:issue"))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .header("Authorization", authHeader)
            .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8))
            .build();

    HttpResponse<String> httpResponse =
        rawHttpClient.send(httpRequest, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    assertEquals(200, httpResponse.statusCode());
    assertValidStsRequest(csrBytes);

    IssueCertificateResponse.Builder responseBuilder = IssueCertificateResponse.newBuilder();
    JsonFormat.parser().ignoringUnknownFields().merge(httpResponse.body(), responseBuilder);
    IssueCertificateResponse response = responseBuilder.build();

    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    assertEquals(2, response.getSignedCertificatesCount());

    X509Certificate signedCert =
        (X509Certificate)
            cf.generateCertificate(
                new ByteArrayInputStream(response.getSignedCertificates(0).toByteArray()));
    X509Certificate rootCert =
        injector
            .getInstance(TrustPackageProvider.class)
            .getActiveTrustPackage()
            .selfSignedBundles()
            .get(0)
            .bundle()
            .certificate();
    X509Certificate responseRootCert =
        (X509Certificate)
            cf.generateCertificate(
                new ByteArrayInputStream(response.getSignedCertificates(1).toByteArray()));
    assertEquals(rootCert, responseRootCert);

    signedCert.verify(rootCert.getPublicKey());
    rootCert.verify(rootCert.getPublicKey());
    assertEquals(extractCsrPublicKey(csrBytes), signedCert.getPublicKey());
    assertEquals("CN=krs", signedCert.getSubjectX500Principal().getName());

    // Verify certificate validity.
    assertThat(signedCert.getNotBefore().toInstant())
        .isEqualTo(testTime.minus(TransparentCaService.CLOCK_SKEW_TOLERANCE));
    assertThat(signedCert.getNotAfter().toInstant()).isEqualTo(testTime.plusSeconds(3600));

    // Verify the SAN extension.
    String expectedSpiffeId =
        "spiffe://pcit.goog.tca.local.test/operator/pcit.goog/"
            + goldenRequest.getAccountId()
            + "/publisher/pcit.goog/pcit-release-bot/workload/krs";
    GeneralNames names =
        GeneralNames.getInstance(
            ASN1OctetString.getInstance(
                    signedCert.getExtensionValue(Extension.subjectAlternativeName.getId()))
                .getOctets());
    GeneralName sanEntry = names.getNames()[0];
    assertThat(sanEntry.getTagNo()).isEqualTo(GeneralName.uniformResourceIdentifier);
    assertThat(sanEntry.getName().toString()).isEqualTo(expectedSpiffeId);

    // Verify leaf Basic Constraints and Key Usage extensions.
    assertThat(signedCert.getBasicConstraints()).isEqualTo(-1);
    boolean[] keyUsage = signedCert.getKeyUsage();
    assertThat(keyUsage).isNotNull();
    assertThat(keyUsage[0]).isTrue(); // digitalSignature
    assertThat(keyUsage[2]).isTrue(); // keyEncipherment
    assertThat(keyUsage[5]).isFalse(); // keyCertSign

    // Verify metrics are collected and exposed.
    AggregatedHttpResponse res = httpClient.get("/metrics").aggregate().join();
    assertThat(res.status()).isEqualTo(HttpStatus.OK);
    assertThat(res.contentUtf8()).contains("tca_server_total_duration_seconds");
    assertThat(res.contentUtf8()).contains("tca_server_response_length");
    assertThat(res.contentUtf8())
        .contains("tca_stsAuthenticationStatus_total{status=\"success\"} 1.0");
    assertThat(res.contentUtf8()).contains("tca_processingStatus_total{status=\"success\"} 1.0");
  }

  @Test
  public void issueCertificate_validRequest_fails_when_missing_policy_file() throws Exception {
    Instant testTime = goldenRequest.getCaptureTime().truncatedTo(ChronoUnit.SECONDS);
    timeProvider.setNow(testTime);
    mockStsServer.enqueue(stsOkResponse(goldenRequest.getAccountId(), assumedRoleArn));

    IssueCertificateRequest request = goldenRequest.getRequestBody();
    StatusRuntimeException thrown =
        assertThrows(
            StatusRuntimeException.class,
            () ->
                withAwsStsAuthForCsr(request.getCertificateSigningRequest().toByteArray(), testTime)
                    .issueCertificate(request));

    assertEquals(Status.Code.INVALID_ARGUMENT, thrown.getStatus().getCode());
    assertThat(thrown.getStatus().getDescription())
        .contains("No single policy supports requested AWS caller");

    AggregatedHttpResponse res = httpClient.get("/metrics").aggregate().join();
    assertThat(res.status()).isEqualTo(HttpStatus.OK);
    assertThat(res.contentUtf8())
        .contains("tca_processingStatus_total{status=\"missing_policy\"} 1.0");
  }

  @Test
  public void stsMetrics_collectedAndExposed_succeeds() {
    Metrics metrics = injector.getInstance(Metrics.class);

    AggregatedHttpResponse initialRes = httpClient.get("/metrics").aggregate().join();
    assertThat(initialRes.status()).isEqualTo(HttpStatus.OK);
    assertThat(initialRes.contentUtf8())
        .contains(
            "# HELP tca_stsAuthenticationStatus_total Metrics tracking for"
                + " tca.stsAuthenticationStatus");
    assertThat(initialRes.contentUtf8())
        .contains("# TYPE tca_stsAuthenticationStatus_total counter");
    assertThat(initialRes.contentUtf8())
        .contains("tca_stsAuthenticationStatus_total{status=\"success\"} 0.0");
    assertThat(initialRes.contentUtf8())
        .contains("tca_stsAuthenticationStatus_total{status=\"failure\"} 0.0");

    metrics.incrementStsAuthenticationCounter(com.google.tca.domain.metric.Status.SUCCESS);
    metrics.incrementProcessingCounter(ProcessingStatus.SUCCESS);

    AggregatedHttpResponse res = httpClient.get("/metrics").aggregate().join();
    assertThat(res.status()).isEqualTo(HttpStatus.OK);
    assertThat(res.contentUtf8())
        .contains("tca_stsAuthenticationStatus_total{status=\"success\"} 1.0");
    assertThat(res.contentUtf8())
        .contains("tca_stsAuthenticationStatus_total{status=\"failure\"} 0.0");
    assertThat(res.contentUtf8()).contains("tca_processingStatus_total{status=\"success\"} 1.0");
  }

  @Test
  public void issueCertificate_fails_when_policy_identity_mismatched() throws Exception {
    uploadMismatchedPolicyToS3(
        AwsStsAuthenticator.AWS_STS_ISSUER,
        normalizedRoleArn,
        "mismatched-sub",
        goldenRequest.getPcr0Hex(),
        goldenRequest.getAccountId(),
        goldenRequest.getRegion());
    Instant testTime = goldenRequest.getCaptureTime().truncatedTo(ChronoUnit.SECONDS);
    timeProvider.setNow(testTime);
    mockStsServer.enqueue(stsOkResponse(goldenRequest.getAccountId(), assumedRoleArn));

    IssueCertificateRequest request = goldenRequest.getRequestBody();
    StatusRuntimeException thrown =
        assertThrows(
            StatusRuntimeException.class,
            () ->
                withAwsStsAuthForCsr(request.getCertificateSigningRequest().toByteArray(), testTime)
                    .issueCertificate(request));

    assertEquals(Status.Code.INVALID_ARGUMENT, thrown.getStatus().getCode());
    assertThat(thrown.getStatus().getDescription()).contains("Policy identity mismatch");

    AggregatedHttpResponse res = httpClient.get("/metrics").aggregate().join();
    assertThat(res.status()).isEqualTo(HttpStatus.OK);
    assertThat(res.contentUtf8())
        .contains("tca_processingStatus_total{status=\"policy_identity_mismatch\"} 1.0");
  }

  @Test
  public void issueCertificate_multiplePoliciesInFile_fails() throws Exception {
    String basePolicy =
        renderAwsPolicy(
            AwsStsAuthenticator.AWS_STS_ISSUER,
            normalizedRoleArn,
            goldenRequest.getPcr0Hex(),
            goldenRequest.getAccountId(),
            goldenRequest.getRegion());
    String secondEntry =
        "\npolicies {\n"
            + "  key: \"pcit-release-bot@pcit.goog/other-workload\"\n"
            + "  value {\n"
            + "    publisher_id: \"pcit-release-bot@pcit.goog\"\n"
            + "    workload_id: \"other-workload\"\n"
            + "    operator_domain: \"pcit.goog\"\n"
            + "    operator_role: \""
            + goldenRequest.getAccountId()
            + "\"\n"
            + "    certificate_attributes {\n"
            + "      max_certificate_validity { seconds: 3600 }\n"
            + "      x509_extensions { basic_constraints { leaf_certificate {} } }\n"
            + "      certificate_subject { attributes { key: \"2.5.4.3\" value: \"other\" } }\n"
            + "    }\n"
            + "    reference_values {\n"
            + "      aws_reference_values {\n"
            + "        allowed_pcr0_hex: \""
            + goldenRequest.getPcr0Hex()
            + "\"\n"
            + "        expected_account_id: \""
            + goldenRequest.getAccountId()
            + "\"\n"
            + "        allowed_regions: \""
            + goldenRequest.getRegion()
            + "\"\n"
            + "      }\n"
            + "    }\n"
            + "  }\n"
            + "}\n";
    String key =
        new CallerIdentity(AwsStsAuthenticator.AWS_STS_ISSUER, normalizedRoleArn, Set.of())
            .getClientId();
    uploadFileToS3(key, basePolicy + secondEntry);
    Instant testTime = goldenRequest.getCaptureTime().truncatedTo(ChronoUnit.SECONDS);
    timeProvider.setNow(testTime);
    mockStsServer.enqueue(stsOkResponse(goldenRequest.getAccountId(), assumedRoleArn));

    IssueCertificateRequest request = goldenRequest.getRequestBody();
    StatusRuntimeException thrown =
        assertThrows(
            StatusRuntimeException.class,
            () ->
                withAwsStsAuthForCsr(request.getCertificateSigningRequest().toByteArray(), testTime)
                    .issueCertificate(request));

    assertEquals(Status.Code.INVALID_ARGUMENT, thrown.getStatus().getCode());
    assertThat(thrown.getStatus().getDescription())
        .contains("No single policy supports requested AWS caller");
  }

  @Test
  public void issueCertificate_sts403_returnsUnauthenticated() throws Exception {
    Instant testTime = goldenRequest.getCaptureTime().truncatedTo(ChronoUnit.SECONDS);
    timeProvider.setNow(testTime);
    IssueCertificateRequest request = goldenRequest.getRequestBody();

    mockStsServer.enqueue(new MockResponse().setResponseCode(403).setBody("Forbidden"));
    StatusRuntimeException forbidden =
        assertThrows(
            StatusRuntimeException.class,
            () ->
                withAwsStsAuthForCsr(request.getCertificateSigningRequest().toByteArray(), testTime)
                    .issueCertificate(request));
    assertEquals(Status.Code.UNAUTHENTICATED, forbidden.getStatus().getCode());

    AggregatedHttpResponse res = httpClient.get("/metrics").aggregate().join();
    assertThat(res.status()).isEqualTo(HttpStatus.OK);
    assertThat(res.contentUtf8())
        .contains("tca_stsAuthenticationStatus_total{status=\"failure\"} 1.0");
  }

  @Test
  public void issueCertificate_sts503_returnsUnavailable() throws Exception {
    Instant testTime = goldenRequest.getCaptureTime().truncatedTo(ChronoUnit.SECONDS);
    timeProvider.setNow(testTime);
    IssueCertificateRequest request = goldenRequest.getRequestBody();

    mockStsServer.enqueue(new MockResponse().setResponseCode(503).setBody("Unavailable"));
    StatusRuntimeException unavailable =
        assertThrows(
            StatusRuntimeException.class,
            () ->
                withAwsStsAuthForCsr(request.getCertificateSigningRequest().toByteArray(), testTime)
                    .issueCertificate(request));
    assertEquals(Status.Code.UNAVAILABLE, unavailable.getStatus().getCode());
  }

  @Test
  public void issueCertificate_wrongPcr0_fails() throws Exception {
    uploadPolicyToS3(
        AwsStsAuthenticator.AWS_STS_ISSUER,
        normalizedRoleArn,
        "f".repeat(96),
        goldenRequest.getAccountId(),
        goldenRequest.getRegion());
    Instant testTime = goldenRequest.getCaptureTime().truncatedTo(ChronoUnit.SECONDS);
    timeProvider.setNow(testTime);
    mockStsServer.enqueue(stsOkResponse(goldenRequest.getAccountId(), assumedRoleArn));

    IssueCertificateRequest request = goldenRequest.getRequestBody();
    StatusRuntimeException wrongPcr0 =
        assertThrows(
            StatusRuntimeException.class,
            () ->
                withAwsStsAuthForCsr(request.getCertificateSigningRequest().toByteArray(), testTime)
                    .issueCertificate(request));
    assertEquals(Status.Code.INVALID_ARGUMENT, wrongPcr0.getStatus().getCode());
    assertThat(wrongPcr0.getStatus().getDescription()).contains("Attestation token is not valid");
  }

  @Test
  public void issueCertificate_staleTimestamp_fails() throws Exception {
    uploadPolicyToS3(
        AwsStsAuthenticator.AWS_STS_ISSUER,
        normalizedRoleArn,
        goldenRequest.getPcr0Hex(),
        goldenRequest.getAccountId(),
        goldenRequest.getRegion());
    Instant testTime = goldenRequest.getCaptureTime().truncatedTo(ChronoUnit.SECONDS);
    Instant staleTime = testTime.plus(Duration.ofMinutes(10));
    timeProvider.setNow(staleTime);
    mockStsServer.enqueue(stsOkResponse(goldenRequest.getAccountId(), assumedRoleArn));

    IssueCertificateRequest request = goldenRequest.getRequestBody();
    StatusRuntimeException stale =
        assertThrows(
            StatusRuntimeException.class,
            () ->
                withAwsStsAuthForCsr(
                        request.getCertificateSigningRequest().toByteArray(), staleTime)
                    .issueCertificate(request));
    assertEquals(Status.Code.INVALID_ARGUMENT, stale.getStatus().getCode());
    assertThat(stale.getStatus().getDescription()).contains("Attestation token is not valid");
  }

  private static MockResponse stsOkResponse(String account, String arn) {
    String json =
        String.format(
            "{\"GetCallerIdentityResponse\":{\"GetCallerIdentityResult\":"
                + "{\"Account\":\"%s\",\"Arn\":\"%s\",\"UserId\":\"AROA123:i-123\"}}}",
            account, arn);
    return new MockResponse()
        .setResponseCode(200)
        .addHeader("Content-Type", "application/json")
        .setBody(json);
  }

  private static String readTestFile(String path) throws Exception {
    return Files.readString(Paths.get(path));
  }

  private void uploadFileToS3(String key, String content) {
    s3Client.putObject(
        PutObjectRequest.builder().bucket(BUCKET_NAME).key(key).build(),
        RequestBody.fromString(content));
  }

  private void uploadPolicyToS3(
      String issuer, String subject, String pcr0Hex, String accountId, String region)
      throws Exception {
    uploadMismatchedPolicyToS3(issuer, subject, subject, pcr0Hex, accountId, region);
  }

  private void uploadMismatchedPolicyToS3(
      String issuer,
      String keySubject,
      String policySubject,
      String pcr0Hex,
      String accountId,
      String region)
      throws Exception {
    String policy = renderAwsPolicy(issuer, policySubject, pcr0Hex, accountId, region);
    String key = new CallerIdentity(issuer, keySubject, Set.of()).getClientId();
    uploadFileToS3(key, policy);
  }

  private static String renderAwsPolicy(
      String issuer, String policySubject, String pcr0Hex, String accountId, String region)
      throws Exception {
    return readTestFile(POLICY_PATH)
        .replace("{issuer_to_replace}", issuer)
        .replace("{subject_to_replace}", policySubject)
        .replace("{pcr0_to_replace}", pcr0Hex)
        .replace("{account_id_to_replace}", accountId)
        .replace("{region_to_replace}", region);
  }

  private static final class FakeTimeProvider implements TimeProvider {
    private volatile Instant now = Instant.EPOCH;

    void setNow(Instant now) {
      this.now = now;
    }

    @Override
    public long currentTimeMillis() {
      return now.toEpochMilli();
    }

    @Override
    public Instant now() {
      return now;
    }
  }
}
