/*
 * Copyright 2026 Maritime Connectivity Platform Consortium
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package net.maritimeconnectivity.identityregistry.controllers;

import jakarta.persistence.EntityManager;
import net.maritimeconnectivity.identityregistry.model.database.Certificate;
import net.maritimeconnectivity.identityregistry.model.database.Organization;
import net.maritimeconnectivity.identityregistry.model.database.VesselImage;
import net.maritimeconnectivity.identityregistry.model.database.entities.Service;
import net.maritimeconnectivity.identityregistry.model.database.entities.Vessel;
import net.maritimeconnectivity.identityregistry.repositories.CertificateRepository;
import net.maritimeconnectivity.identityregistry.repositories.OrganizationRepository;
import net.maritimeconnectivity.identityregistry.repositories.ServiceRepository;
import net.maritimeconnectivity.identityregistry.repositories.VesselRepository;
import net.maritimeconnectivity.identityregistry.utils.MrnUtil;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.context.web.WebAppConfiguration;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.HashSet;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

/**
 * Zero-mock end-to-end Spring Boot + Spring Security + H2/JPA regression test suite
 * verifying tenant isolation, MRN boundary validation, OIDC secret redaction,
 * SECOM prefix scoping, vessel image ownership, and OSIV safety.
 */
@ExtendWith(SpringExtension.class)
@SpringBootTest
@ContextConfiguration
@WebAppConfiguration
@ActiveProfiles("test")
class TenantIsolationAndRedactionRegressionTests {

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private MrnUtil mrnUtil;

    @Autowired
    private OrganizationRepository organizationRepository;

    @Autowired
    private ServiceRepository serviceRepository;

    @Autowired
    private VesselRepository vesselRepository;

    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private EntityManager entityManager;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @MockitoBean
    private JwtDecoder jwtDecoder;

    private MockMvc mvc;
    private String tag;

    private Organization orgPrefix;
    private Organization orgVictim;
    private Organization orgDot;
    private Organization orgUnrelated;
    private Service victimService;
    private Service prefixService;
    private Vessel victimVessel;

    @BeforeEach
    void setUp() {
        jdbcTemplate.execute("ALTER TABLE certificates ALTER COLUMN serial_number NUMERIC(64, 0)");
        mvc = MockMvcBuilders
                .webAppContextSetup(context)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();

        tag = "t" + UUID.randomUUID().toString().substring(0, 6);

        orgPrefix = createOrg("urn:mrn:mcp:org:idp1:" + tag, "Prefix Org");
        orgVictim = createOrg("urn:mrn:mcp:org:idp1:" + tag + "-dk", "Victim Org");
        orgDot = createOrg("urn:mrn:mcp:org:idp1:" + tag + ".dk", "Dot Org");
        orgUnrelated = createOrg("urn:mrn:mcp:org:idp1:other" + tag, "Unrelated Org");

        victimVessel = new Vessel();
        victimVessel.setMrn("urn:mrn:mcp:vessel:idp1:" + tag + "-dk:patrol");
        victimVessel.setName("Victim Patrol");
        victimVessel.setIdOrganization(orgVictim.getId());
        victimVessel.setAttributes(new HashSet<>());
        victimVessel.setCertificates(new HashSet<>());
        VesselImage img = new VesselImage();
        img.setImage(new byte[]{1, 2, 3, 4});
        img.setVessel(victimVessel);
        victimVessel.setImage(img);
        victimVessel = vesselRepository.save(victimVessel);

        victimService = new Service();
        victimService.setMrn("urn:mrn:mcp:service:idp1:" + tag + "-dk:s124");
        victimService.setName("Victim S-124 Service");
        victimService.setIdOrganization(orgVictim.getId());
        victimService.setOidcAccessType("confidential");
        victimService.setOidcClientId(victimService.getMrn());
        victimService.setOidcClientSecret("VICTIM-SECRET-" + tag);
        victimService.setOidcRedirectUri("https://victim.example/cb");
        victimService.setVessel(victimVessel);
        victimService.setCertificates(new HashSet<>());
        victimService = serviceRepository.save(victimService);

        prefixService = new Service();
        prefixService.setMrn("urn:mrn:mcp:service:idp1:" + tag + ":aaa-first");
        prefixService.setName("Prefix First Service");
        prefixService.setIdOrganization(orgPrefix.getId());
        prefixService.setOidcAccessType("confidential");
        prefixService.setOidcClientId(prefixService.getMrn());
        prefixService.setOidcClientSecret("PREFIX-SECRET-" + tag);
        prefixService.setOidcRedirectUri("https://prefix.example/cb");
        prefixService.setCertificates(new HashSet<>());
        prefixService = serviceRepository.save(prefixService);
    }

    private Organization createOrg(String mrn, String name) {
        Organization org = new Organization();
        org.setMrn(mrn);
        org.setName(name);
        org.setEmail(name.toLowerCase().replace(" ", "") + "@example.org");
        org.setUrl("https://example.org");
        org.setAddress("Harbour Road 1");
        org.setCountry("Denmark");
        org.setApproved(true);
        org.setCertificateAuthority("urn:mrn:mcp:ca:idp1:mcp-idreg");
        org.setFederationType("test-idp");
        org.setIdentityProviderAttributes(new HashSet<>());
        org.setCertificates(new HashSet<>());
        return organizationRepository.save(org);
    }

    @Test
    void test01_mrnUtilRejectsPrefixCollisionAndRegexMetacharacters() {
        assertFalse(
                mrnUtil.entityMrnCorrespondsToOrgMrn(
                        "urn:mrn:mcp:vessel:idp1:dma-dk:patrol1",
                        "urn:mrn:mcp:org:idp1:dma"),
                "Natural prefix collision (dma vs dma-dk) must be rejected");
        assertFalse(
                mrnUtil.entityMrnCorrespondsToOrgMrn(
                        "urn:mrn:mcp:service:idp1:dma-dk:s124",
                        "urn:mrn:mcp:org:idp1:dma.dk"),
                "Dot wildcard (dma.dk vs dma-dk) must be rejected");
        assertFalse(
                mrnUtil.entityMrnCorrespondsToOrgMrn(
                        "urn:mrn:mcp:service:idp1:uscg:navwarn",
                        "urn:mrn:mcp:org:idp1:."),
                "Single-dot org MRN must not match foreign org entities");
        assertTrue(
                mrnUtil.entityMrnCorrespondsToOrgMrn(
                        "urn:mrn:mcp:service:idp1:org(1:s1",
                        "urn:mrn:mcp:org:idp1:org(1"),
                "Literal parenthesis in org MRN must not throw PatternSyntaxException");
        assertFalse(
                mrnUtil.entityMrnCorrespondsToOrgMrn(
                        "urn:mrn:mcp:service:idp1:dma:",
                        "urn:mrn:mcp:org:idp1:dma"),
                "Trailing colon with empty entity ID must be rejected");
    }

    @Test
    void test02_sameOrgRoleUserCannotReadOidcSecretViaSingleServiceOidcAndX509() throws Exception {
        Authentication oidcUser = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:" + tag + "-dk:alice",
                orgVictim.getMrn(),
                "ROLE_USER",
                "");
        MvcResult oidcRes = mvc.perform(get("/oidc/api/org/" + orgVictim.getMrn() + "/service/" + victimService.getMrn())
                        .with(authentication(oidcUser)))
                .andReturn();
        assertEquals(200, oidcRes.getResponse().getStatus());
        assertFalse(
                oidcRes.getResponse().getContentAsString().contains(victimService.getOidcClientSecret()),
                "OIDC ROLE_USER leaked plaintext oidcClientSecret via GET /oidc/api/org/{org}/service/{mrn}: "
                        + oidcRes.getResponse().getContentAsString());

        Authentication x509User = TokenGenerator.generatePreAuthenticatedAuthenticationToken(
                orgVictim.getMrn(), "ROLE_USER");
        MvcResult x509Res = mvc.perform(get("/x509/api/org/" + orgVictim.getMrn() + "/service/" + victimService.getMrn())
                        .with(authentication(x509User)))
                .andReturn();
        assertEquals(200, x509Res.getResponse().getStatus());
        assertFalse(
                x509Res.getResponse().getContentAsString().contains(victimService.getOidcClientSecret()),
                "X.509 ROLE_USER leaked plaintext oidcClientSecret via GET /x509/api/org/{org}/service/{mrn}");
    }

    @Test
    void test03_sameOrgRoleUserCannotReadOidcSecretViaVesselServices() throws Exception {
        Authentication oidcUser = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:" + tag + "-dk:alice",
                orgVictim.getMrn(),
                "ROLE_USER",
                "");
        MvcResult res = mvc.perform(get("/oidc/api/org/" + orgVictim.getMrn() + "/vessel/" + victimVessel.getMrn() + "/services")
                        .with(authentication(oidcUser)))
                .andReturn();
        assertEquals(200, res.getResponse().getStatus());
        assertFalse(
                res.getResponse().getContentAsString().contains(victimService.getOidcClientSecret()),
                "Same-org ROLE_USER leaked plaintext oidcClientSecret via GET /vessel/{mrn}/services: "
                        + res.getResponse().getContentAsString());
    }

    @Test
    void test04_crossOrgPrefixAndDotCannotReadForeignServiceOrOidcSecret() throws Exception {
        Authentication prefixUser = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:" + tag + ":bob",
                orgPrefix.getMrn(),
                "ROLE_USER",
                "");
        MvcResult prefixRes = mvc.perform(get("/oidc/api/org/" + orgPrefix.getMrn() + "/service/" + victimService.getMrn())
                        .with(authentication(prefixUser)))
                .andReturn();
        assertTrue(prefixRes.getResponse().getStatus() == 400 || prefixRes.getResponse().getStatus() == 403,
                "Prefix-colliding org ROLE_USER accessed foreign service with HTTP " + prefixRes.getResponse().getStatus()
                        + " body=" + prefixRes.getResponse().getContentAsString());
        assertFalse(prefixRes.getResponse().getContentAsString().contains(victimService.getOidcClientSecret()));

        Authentication dotUser = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:" + tag + ".dk:eve",
                orgDot.getMrn(),
                "ROLE_USER",
                "");
        MvcResult dotRes = mvc.perform(get("/oidc/api/org/" + orgDot.getMrn() + "/service/" + victimService.getMrn())
                        .with(authentication(dotUser)))
                .andReturn();
        assertTrue(dotRes.getResponse().getStatus() == 400 || dotRes.getResponse().getStatus() == 403,
                "Dot-wildcard org ROLE_USER accessed foreign service with HTTP " + dotRes.getResponse().getStatus()
                        + " body=" + dotRes.getResponse().getContentAsString());
        assertFalse(dotRes.getResponse().getContentAsString().contains(victimService.getOidcClientSecret()));
    }

    @Test
    void test05_crossOrgNestedAndPrefixAdminCannotReadForeignServicesInPaginatedPrefixQuery() throws Exception {
        // Save parent org's service FIRST so it is element[0] in the default Page ordering
        Service parentSubService = new Service();
        parentSubService.setMrn("urn:mrn:mcp:service:idp1:" + tag + ":sub-own");
        parentSubService.setName("Parent Sub Service");
        parentSubService.setIdOrganization(orgPrefix.getId());
        parentSubService.setCertificates(new HashSet<>());
        serviceRepository.save(parentSubService);

        // Nested orgs (explicitly supported per MrnUtilsTests.java:66): parent "tag" vs child "tag:sub"
        Organization orgChild = createOrg("urn:mrn:mcp:org:idp1:" + tag + ":sub", "Child Org");
        Service childService = new Service();
        childService.setMrn("urn:mrn:mcp:service:idp1:" + tag + ":sub:svc2");
        childService.setName("Child Secret Service");
        childService.setIdOrganization(orgChild.getId());
        childService.setOidcAccessType("confidential");
        childService.setOidcClientId(childService.getMrn());
        childService.setOidcClientSecret("CHILD-SECRET-" + tag);
        childService.setOidcRedirectUri("https://child.example/cb");
        childService.setCertificates(new HashSet<>());
        childService = serviceRepository.save(childService);

        Authentication parentOrgAdmin = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:" + tag + ":admin",
                orgPrefix.getMrn(),
                "ROLE_ORG_ADMIN",
                "");
        // Query prefix "...:tag:sub" under parent org: parentSubService is element[0] (passes line 183 check!),
        // while childService ("...:tag:sub:svc2", owned by orgChild) rides along in the same Page WITH unredacted oidcClientSecret!
        MvcResult res = mvc.perform(get("/oidc/api/org/" + orgPrefix.getMrn() + "/services/urn:mrn:mcp:service:idp1:" + tag + ":sub")
                        .with(authentication(parentOrgAdmin)))
                .andReturn();
        assertFalse(res.getResponse().getContentAsString().contains(childService.getOidcClientSecret()),
                "Paginated prefix query leaked child org oidcClientSecret via ride-along page element! HTTP="
                        + res.getResponse().getStatus() + " body=" + res.getResponse().getContentAsString());
        assertFalse(res.getResponse().getContentAsString().contains(childService.getMrn()),
                "Paginated prefix query returned foreign child org service inside parent org Page!");
    }

    @Test
    void test06_crossOrgPrefixCannotRegisterForeignVesselAndIssueCertServedBySecom() throws Exception {
        Authentication prefixVesselAdmin = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:" + tag + ":vadmin",
                orgPrefix.getMrn(),
                "ROLE_VESSEL_ADMIN",
                "");
        String foreignVesselMrn = "urn:mrn:mcp:vessel:idp1:" + tag + "-dk:spoofed";
        String body = "{\"mrn\":\"" + foreignVesselMrn + "\",\"name\":\"Spoofed Vessel\"}";
        MvcResult createRes = mvc.perform(post("/oidc/api/org/" + orgPrefix.getMrn() + "/vessel")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body)
                        .with(authentication(prefixVesselAdmin)))
                .andReturn();

        if (createRes.getResponse().getStatus() == 201) {
            // Confirm full impact on unpatched code: can also sign real Sub-CA cert & serve via SECOM
            String csr = new ClassPathResource("ecCsr.csr").getContentAsString(StandardCharsets.UTF_8);
            MvcResult certRes = mvc.perform(post("/oidc/api/org/" + orgPrefix.getMrn() + "/vessel/" + foreignVesselMrn + "/certificate/issue-new/csr")
                            .contentType(MediaType.TEXT_PLAIN)
                            .content(csr)
                            .with(authentication(prefixVesselAdmin)))
                    .andReturn();
            MvcResult secomRes = mvc.perform(get("/secom/v1/publicKey/" + foreignVesselMrn)).andReturn();
            assertEquals(400, createRes.getResponse().getStatus(),
                    "Cross-org vessel creation SUCCEEDED (HTTP 201), cert issuance HTTP=" + certRes.getResponse().getStatus()
                            + ", unauthenticated SECOM publicKey HTTP=" + secomRes.getResponse().getStatus()
                            + " (PEM length=" + secomRes.getResponse().getContentAsString().length() + ")");
        }
        assertEquals(400, createRes.getResponse().getStatus());
    }

    @Test
    void test07_crossOrgPrefixCannotReadForeignVesselServices() throws Exception {
        Authentication prefixUser = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:" + tag + ":bob",
                orgPrefix.getMrn(),
                "ROLE_USER",
                "");
        MvcResult res = mvc.perform(get("/oidc/api/org/" + orgPrefix.getMrn() + "/vessel/" + victimVessel.getMrn() + "/services")
                        .with(authentication(prefixUser)))
                .andReturn();
        assertTrue(res.getResponse().getStatus() == 400 || res.getResponse().getStatus() == 403,
                "Cross-org vessel services lookup succeeded with HTTP " + res.getResponse().getStatus()
                        + " body=" + res.getResponse().getContentAsString());
        assertFalse(res.getResponse().getContentAsString().contains(victimService.getOidcClientSecret()));
    }

    @Test
    void test08_unrelatedOrgCannotReadOverwriteOrDeleteForeignVesselImage() throws Exception {
        Authentication otherVesselAdmin = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:other" + tag + ":vadmin",
                orgUnrelated.getMrn(),
                "ROLE_VESSEL_ADMIN",
                "");

        MvcResult getRes = mvc.perform(get("/oidc/api/org/" + orgUnrelated.getMrn() + "/vessel/" + victimVessel.getMrn() + "/vesselImage")
                        .with(authentication(otherVesselAdmin)))
                .andReturn();
        assertTrue(getRes.getResponse().getStatus() == 400 || getRes.getResponse().getStatus() == 403,
                "Unrelated org read foreign vessel image with HTTP " + getRes.getResponse().getStatus());

        BufferedImage bi = new BufferedImage(10, 10, BufferedImage.TYPE_INT_RGB);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ImageIO.write(bi, "png", baos);
        MvcResult putRes = mvc.perform(put("/oidc/api/org/" + orgUnrelated.getMrn() + "/vessel/" + victimVessel.getMrn() + "/vesselImage")
                        .contentType(MediaType.IMAGE_PNG)
                        .content(baos.toByteArray())
                        .with(authentication(otherVesselAdmin)))
                .andReturn();
        assertTrue(putRes.getResponse().getStatus() == 400 || putRes.getResponse().getStatus() == 403,
                "Unrelated org overwrote foreign vessel image with HTTP " + putRes.getResponse().getStatus());

        MvcResult delRes = mvc.perform(delete("/oidc/api/org/" + orgUnrelated.getMrn() + "/vessel/" + victimVessel.getMrn() + "/vesselImage")
                        .with(authentication(otherVesselAdmin)))
                .andReturn();
        assertTrue(delRes.getResponse().getStatus() == 400 || delRes.getResponse().getStatus() == 403,
                "Unrelated org deleted foreign vessel image with HTTP " + delRes.getResponse().getStatus());
    }

    @Test
    void test09_secomPrefixLookupMustNotCrossOrgBoundary() throws Exception {
        // Attach an active certificate ONLY to victimService (orgVictim: tag + "-dk")
        Certificate cert = new Certificate();
        cert.setCertificate("-----BEGIN CERTIFICATE-----\nDUMMY_VICTIM_CERT\n-----END CERTIFICATE-----\n");
        cert.setStart(Date.from(Instant.now().minus(1, ChronoUnit.DAYS)));
        cert.setEnd(Date.from(Instant.now().plus(30, ChronoUnit.DAYS)));
        cert.setSerialNumber(BigInteger.valueOf(System.nanoTime()));
        cert.setRevoked(false);
        cert.setCertificateAuthority("urn:mrn:mcp:ca:idp1:mcp-idreg");
        cert.setService(victimService);
        certificateRepository.save(cert);

        // Remove prefixService so ONLY victimService starts with "urn:mrn:mcp:service:idp1:" + tag
        serviceRepository.deleteById(prefixService.getId());

        // Unauthenticated SECOM query for orgPrefix's namespace must NOT return orgVictim's certificate
        MvcResult res = mvc.perform(get("/secom/v1/publicKey/urn:mrn:mcp:service:idp1:" + tag))
                .andReturn();
        assertEquals(404, res.getResponse().getStatus(),
                "Unauthenticated SECOM prefix lookup returned foreign org cert! HTTP=" + res.getResponse().getStatus()
                        + " body=" + res.getResponse().getContentAsString());
    }

    @Test
    void test10_serviceAdminCertIssuancePreservesOidcSecretInDatabase() throws Exception {
        Authentication serviceAdmin = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:" + tag + "-dk:sadmin",
                orgVictim.getMrn(),
                "ROLE_SERVICE_ADMIN",
                "");
        String csr = new ClassPathResource("ecCsr.csr").getContentAsString(StandardCharsets.UTF_8);
        MvcResult certRes = mvc.perform(post("/oidc/api/org/" + orgVictim.getMrn() + "/service/" + victimService.getMrn() + "/certificate/issue-new/csr")
                        .contentType(MediaType.TEXT_PLAIN)
                        .content(csr)
                        .with(authentication(serviceAdmin)))
                .andReturn();
        assertEquals(201, certRes.getResponse().getStatus(),
                "SERVICE_ADMIN cert issuance failed: " + certRes.getResponse().getContentAsString());

        entityManager.clear();
        Service reloaded = serviceRepository.findById(victimService.getId()).orElse(null);
        assertNotNull(reloaded);
        assertEquals("VICTIM-SECRET-" + tag, reloaded.getOidcClientSecret(),
                "OSIV dirty-flush wiped oidcClientSecret in DB during SERVICE_ADMIN cert issuance!");
        assertEquals("confidential", reloaded.getOidcAccessType());
    }

    @Test
    void test11_legacyVersionedServiceRedactsOidcSecretForRoleUser() throws Exception {
        // Insert a legacy versioned service via SQL (since instance_version column is insertable=false)
        jdbcTemplate.update(
                "UPDATE services SET instance_version = '1.0.0' WHERE id = ?",
                victimService.getId());
        Authentication oidcUser = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:" + tag + "-dk:alice",
                orgVictim.getMrn(),
                "ROLE_USER",
                "");
        MvcResult res = mvc.perform(get("/oidc/api/org/" + orgVictim.getMrn() + "/service/" + victimService.getMrn() + "/1.0.0")
                        .with(authentication(oidcUser)))
                .andReturn();
        assertEquals(200, res.getResponse().getStatus());
        assertFalse(res.getResponse().getContentAsString().contains(victimService.getOidcClientSecret()),
                "Versioned service endpoint leaked plaintext oidcClientSecret to ROLE_USER: "
                        + res.getResponse().getContentAsString());
    }

    @Test
    void test12_sameOrgAdminAndSiteAdminStillReceiveOidcSecret() throws Exception {
        Authentication sameOrgAdmin = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:" + tag + "-dk:admin",
                orgVictim.getMrn(),
                "ROLE_ORG_ADMIN",
                "");
        MvcResult svcRes = mvc.perform(get("/oidc/api/org/" + orgVictim.getMrn() + "/service/" + victimService.getMrn())
                        .with(authentication(sameOrgAdmin)))
                .andReturn();
        assertEquals(200, svcRes.getResponse().getStatus());
        assertTrue(svcRes.getResponse().getContentAsString().contains(victimService.getOidcClientSecret()),
                "Same-org ORG_ADMIN should still receive oidcClientSecret");

        MvcResult vesselSvcRes = mvc.perform(get("/oidc/api/org/" + orgVictim.getMrn() + "/vessel/" + victimVessel.getMrn() + "/services")
                        .with(authentication(sameOrgAdmin)))
                .andReturn();
        assertEquals(200, vesselSvcRes.getResponse().getStatus());
        assertTrue(vesselSvcRes.getResponse().getContentAsString().contains(victimService.getOidcClientSecret()),
                "Same-org ORG_ADMIN should still receive vessel-linked service oidcClientSecret");

        Authentication siteAdmin = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:other" + tag + ":siteadmin",
                orgUnrelated.getMrn(),
                "ROLE_SITE_ADMIN",
                "");
        MvcResult siteRes = mvc.perform(get("/oidc/api/org/" + orgVictim.getMrn() + "/service/" + victimService.getMrn())
                        .with(authentication(siteAdmin)))
                .andReturn();
        assertEquals(200, siteRes.getResponse().getStatus());
        assertTrue(siteRes.getResponse().getContentAsString().contains(victimService.getOidcClientSecret()),
                "SITE_ADMIN should still receive oidcClientSecret");
    }

    @Test
    void test13_sameOrgVesselAdminCanStillReadUpdateAndDeleteOwnVesselImage() throws Exception {
        Authentication ownVesselAdmin = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:" + tag + "-dk:vadmin",
                orgVictim.getMrn(),
                "ROLE_VESSEL_ADMIN",
                "");

        MvcResult getRes = mvc.perform(get("/oidc/api/org/" + orgVictim.getMrn() + "/vessel/" + victimVessel.getMrn() + "/vesselImage")
                        .with(authentication(ownVesselAdmin)))
                .andReturn();
        assertEquals(200, getRes.getResponse().getStatus());

        BufferedImage bi = new BufferedImage(10, 10, BufferedImage.TYPE_INT_RGB);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ImageIO.write(bi, "png", baos);
        MvcResult putRes = mvc.perform(put("/oidc/api/org/" + orgVictim.getMrn() + "/vessel/" + victimVessel.getMrn() + "/vesselImage")
                        .contentType(MediaType.IMAGE_PNG)
                        .content(baos.toByteArray())
                        .with(authentication(ownVesselAdmin)))
                .andReturn();
        assertEquals(201, putRes.getResponse().getStatus());

        MvcResult delRes = mvc.perform(delete("/oidc/api/org/" + orgVictim.getMrn() + "/vessel/" + victimVessel.getMrn() + "/vesselImage")
                        .with(authentication(ownVesselAdmin)))
                .andReturn();
        assertEquals(200, delRes.getResponse().getStatus());
    }

    @Test
    void test14_secomLegitimateExactAndChildPrefixLookupStillWorks() throws Exception {
        Certificate cert = new Certificate();
        cert.setCertificate("-----BEGIN CERTIFICATE-----\nVALID_PREFIX_CERT\n-----END CERTIFICATE-----\n");
        cert.setStart(Date.from(Instant.now().minus(1, ChronoUnit.DAYS)));
        cert.setEnd(Date.from(Instant.now().plus(30, ChronoUnit.DAYS)));
        cert.setSerialNumber(BigInteger.valueOf(System.nanoTime()));
        cert.setRevoked(false);
        cert.setCertificateAuthority("urn:mrn:mcp:ca:idp1:mcp-idreg");
        cert.setService(prefixService);
        certificateRepository.save(cert);

        MvcResult exactRes = mvc.perform(get("/secom/v1/publicKey/" + prefixService.getMrn())).andReturn();
        assertEquals(200, exactRes.getResponse().getStatus());
        assertTrue(exactRes.getResponse().getContentAsString().contains("VALID_PREFIX_CERT"));

        MvcResult childPrefixRes = mvc.perform(get("/secom/v1/publicKey/urn:mrn:mcp:service:idp1:" + tag)).andReturn();
        assertEquals(200, childPrefixRes.getResponse().getStatus());
        assertTrue(childPrefixRes.getResponse().getContentAsString().contains("VALID_PREFIX_CERT"));
    }
}
