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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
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

    @Test
    void test15_nestedOrgParentCannotRegisterEntitiesOrMigrateIntoApprovedChildOrgNamespace() throws Exception {
        Organization parentOrg = createOrg("urn:mrn:mcp:org:idp1:nest" + tag, "Nested Parent Org");
        createOrg("urn:mrn:mcp:org:idp1:nest" + tag + ":test", "Nested Child Org");
        createOrg("urn:mrn:mcp:entity:idp1:nest" + tag + ":entchild", "Nested Entity Child Org");

        Service parentVersionedSvc = new Service();
        parentVersionedSvc.setMrn("urn:mrn:mcp:service:idp1:nest" + tag + ":legacy");
        parentVersionedSvc.setName("Parent Legacy Service");
        parentVersionedSvc.setIdOrganization(parentOrg.getId());
        parentVersionedSvc.setCertificates(new HashSet<>());
        parentVersionedSvc = serviceRepository.save(parentVersionedSvc);
        jdbcTemplate.update("UPDATE services SET instance_version = ? WHERE id = ?", "1.0.0", parentVersionedSvc.getId());

        Authentication parentAdmin = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:nest" + tag + ":admin",
                parentOrg.getMrn(),
                "ROLE_ORG_ADMIN",
                "");

        // Vessel registration into child org namespace (exact, uppercase, multi-level, trailing-colon, exact-length child collision, entity-typed child org)
        for (String targetMrn : new String[]{
                "urn:mrn:mcp:vessel:idp1:nest" + tag + ":test:spoofed",
                "urn:mrn:mcp:vessel:idp1:nest" + tag + ":TEST:spoofed-upper",
                "urn:mrn:mcp:vessel:idp1:nest" + tag + ":test:sub:spoofed-deep",
                "urn:mrn:mcp:vessel:idp1:nest" + tag + ":test:",
                "urn:mrn:mcp:vessel:idp1:nest" + tag + ":test",
                "urn:mrn:mcp:entity:idp1:nest" + tag + ":test",
                "urn:mrn:mcp:vessel:idp1:nest" + tag + ":entchild:spoofed-ent"
        }) {
            String vesselJson = "{\"mrn\":\"" + targetMrn + "\",\"name\":\"Spoofed Vessel\"}";
            MvcResult res = mvc.perform(post("/oidc/api/org/" + parentOrg.getMrn() + "/vessel")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(vesselJson)
                            .with(authentication(parentAdmin)))
                    .andReturn();
            assertEquals(400, res.getResponse().getStatus(),
                    "Parent org must not register vessel under approved child org MRN: " + targetMrn);
        }

        // Device, MMS, Service, and User registrations into child org namespace
        String deviceJson = "{\"mrn\":\"urn:mrn:mcp:device:idp1:nest" + tag + ":test:dev1\",\"name\":\"Spoofed Device\"}";
        assertEquals(400, mvc.perform(post("/oidc/api/org/" + parentOrg.getMrn() + "/device")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(deviceJson)
                        .with(authentication(parentAdmin)))
                .andReturn().getResponse().getStatus());

        String mmsJson = "{\"mrn\":\"urn:mrn:mcp:mms:idp1:nest" + tag + ":test:mms1\",\"name\":\"Spoofed MMS\",\"url\":\"https://mms.example\"}";
        assertEquals(400, mvc.perform(post("/oidc/api/org/" + parentOrg.getMrn() + "/mms")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mmsJson)
                        .with(authentication(parentAdmin)))
                .andReturn().getResponse().getStatus());

        String serviceJson = "{\"mrn\":\"urn:mrn:mcp:service:idp1:nest" + tag + ":test:svc1\",\"name\":\"Spoofed Service\"}";
        assertEquals(400, mvc.perform(post("/oidc/api/org/" + parentOrg.getMrn() + "/service")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(serviceJson)
                        .with(authentication(parentAdmin)))
                .andReturn().getResponse().getStatus());

        String userJson = "{\"mrn\":\"urn:mrn:mcp:user:idp1:nest" + tag + ":test:alice\",\"firstName\":\"Alice\",\"lastName\":\"Smith\",\"email\":\"alice@example.org\"}";
        assertEquals(400, mvc.perform(post("/oidc/api/org/" + parentOrg.getMrn() + "/user")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(userJson)
                        .with(authentication(parentAdmin)))
                .andReturn().getResponse().getStatus());

        // Service MRN migration into child org namespace must also be rejected
        String migrateJson = "{\"mrn\":\"urn:mrn:mcp:service:idp1:nest" + tag + ":test:migrated\"}";
        assertEquals(403, mvc.perform(patch("/oidc/api/org/" + parentOrg.getMrn() + "/service/" + parentVersionedSvc.getMrn() + "/1.0.0/migrate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(migrateJson)
                        .with(authentication(parentAdmin)))
                .andReturn().getResponse().getStatus());
    }

    @Test
    void test16_nestedOrgChildCanRegisterOwnEntitiesAndUnapprovedOrgCannotBlockParent() throws Exception {
        Organization parentOrg = createOrg("urn:mrn:mcp:org:idp1:nestok" + tag, "Nested OK Parent Org");
        Organization childOrg = createOrg("urn:mrn:mcp:org:idp1:nestok" + tag + ":test", "Nested OK Child Org");

        // Unapproved child org must NOT allow unauthenticated /api/org/apply callers to DoS the parent org's namespace
        Organization unapprovedOrg = new Organization();
        unapprovedOrg.setMrn("urn:mrn:mcp:org:idp1:nestok" + tag + ":pending");
        unapprovedOrg.setName("Unapproved Pending Org");
        unapprovedOrg.setEmail("pending@example.org");
        unapprovedOrg.setUrl("https://pending.example.org");
        unapprovedOrg.setAddress("Harbour Road 2");
        unapprovedOrg.setCountry("Denmark");
        unapprovedOrg.setApproved(false);
        unapprovedOrg.setCertificateAuthority("urn:mrn:mcp:ca:idp1:mcp-idreg");
        unapprovedOrg.setFederationType("test-idp");
        unapprovedOrg.setIdentityProviderAttributes(new HashSet<>());
        unapprovedOrg.setCertificates(new HashSet<>());
        organizationRepository.save(unapprovedOrg);

        Authentication childAdmin = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:nestok" + tag + ":test:admin",
                childOrg.getMrn(),
                "ROLE_VESSEL_ADMIN",
                "");
        String childVesselJson = "{\"mrn\":\"urn:mrn:mcp:vessel:idp1:nestok" + tag + ":test:legit\",\"name\":\"Child Legit Vessel\"}";
        assertEquals(201, mvc.perform(post("/oidc/api/org/" + childOrg.getMrn() + "/vessel")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(childVesselJson)
                        .with(authentication(childAdmin)))
                .andReturn().getResponse().getStatus());

        Authentication parentAdmin = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:nestok" + tag + ":admin",
                parentOrg.getMrn(),
                "ROLE_VESSEL_ADMIN",
                "");
        String parentSubVesselJson = "{\"mrn\":\"urn:mrn:mcp:vessel:idp1:nestok" + tag + ":fleet1:legit\",\"name\":\"Parent Sub-Namespace Vessel\"}";
        assertEquals(201, mvc.perform(post("/oidc/api/org/" + parentOrg.getMrn() + "/vessel")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(parentSubVesselJson)
                        .with(authentication(parentAdmin)))
                .andReturn().getResponse().getStatus());

        String parentPendingVesselJson = "{\"mrn\":\"urn:mrn:mcp:vessel:idp1:nestok" + tag + ":pending:legit\",\"name\":\"Parent Unblocked Vessel\"}";
        assertEquals(201, mvc.perform(post("/oidc/api/org/" + parentOrg.getMrn() + "/vessel")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(parentPendingVesselJson)
                        .with(authentication(parentAdmin)))
                .andReturn().getResponse().getStatus());

        // Pre-existing legacy versioned service owned by parent under child prefix can still drop instanceVersion without changing MRN
        Service legacyParentSvc = new Service();
        legacyParentSvc.setMrn("urn:mrn:mcp:service:idp1:nestok" + tag + ":test:preexisting");
        legacyParentSvc.setName("Preexisting Legacy Service");
        legacyParentSvc.setIdOrganization(parentOrg.getId());
        legacyParentSvc.setCertificates(new HashSet<>());
        legacyParentSvc = serviceRepository.save(legacyParentSvc);
        jdbcTemplate.update("UPDATE services SET instance_version = ? WHERE id = ?", "1.0.0", legacyParentSvc.getId());

        Authentication parentSvcAdmin = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:nestok" + tag + ":svcadmin",
                parentOrg.getMrn(),
                "ROLE_SERVICE_ADMIN",
                "");
        String sameMrnMigrateJson = "{\"mrn\":\"" + legacyParentSvc.getMrn() + "\"}";
        assertEquals(204, mvc.perform(patch("/oidc/api/org/" + parentOrg.getMrn() + "/service/" + legacyParentSvc.getMrn() + "/1.0.0/migrate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(sameMrnMigrateJson)
                        .with(authentication(parentSvcAdmin)))
                .andReturn().getResponse().getStatus());
    }

    @Test
    void test17_userCreationAndServiceMigrationRejectMismatchedMrnEntityTypes() throws Exception {
        Organization org = createOrg("urn:mrn:mcp:org:idp1:typechk" + tag, "Entity Type Check Org");
        org.setFederationType("external-idp");
        organizationRepository.save(org);

        Authentication userAdmin = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:typechk" + tag + ":uadmin",
                org.getMrn(),
                "ROLE_USER_ADMIN",
                "");

        // User creation with :vessel: or :org: MRN must be rejected with 400 before DB save or IdP check (405)
        String vesselMrnUserJson = "{\"mrn\":\"urn:mrn:mcp:vessel:idp1:typechk" + tag + ":spoof\",\"firstName\":\"A\",\"lastName\":\"B\",\"email\":\"a@example.org\"}";
        assertEquals(400, mvc.perform(post("/oidc/api/org/" + org.getMrn() + "/user")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(vesselMrnUserJson)
                        .with(authentication(userAdmin)))
                .andReturn().getResponse().getStatus());

        String orgMrnUserJson = "{\"mrn\":\"urn:mrn:mcp:org:idp1:typechk" + tag + ":spoof\",\"firstName\":\"A\",\"lastName\":\"B\",\"email\":\"a@example.org\"}";
        assertEquals(400, mvc.perform(post("/oidc/api/org/" + org.getMrn() + "/user")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(orgMrnUserJson)
                        .with(authentication(userAdmin)))
                .andReturn().getResponse().getStatus());

        // Valid :user: MRN passes entity-type validation (reaches external-idp 405 rather than 400)
        String validUserJson = "{\"mrn\":\"urn:mrn:mcp:user:idp1:typechk" + tag + ":legit\",\"firstName\":\"A\",\"lastName\":\"B\",\"email\":\"a@example.org\"}";
        assertEquals(405, mvc.perform(post("/oidc/api/org/" + org.getMrn() + "/user")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(validUserJson)
                        .with(authentication(userAdmin)))
                .andReturn().getResponse().getStatus());

        // Service MRN migration must reject :vessel: / :org: target MRNs without mutating the stored service
        Service svc = new Service();
        svc.setMrn("urn:mrn:mcp:service:idp1:typechk" + tag + ":leg");
        svc.setName("Legacy Service");
        svc.setIdOrganization(org.getId());
        svc.setCertificates(new HashSet<>());
        svc = serviceRepository.save(svc);
        jdbcTemplate.update("UPDATE services SET instance_version = ? WHERE id = ?", "1.0.0", svc.getId());

        Authentication svcAdmin = TokenGenerator.generateKeycloakToken(
                "urn:mrn:mcp:user:idp1:typechk" + tag + ":sadmin",
                org.getMrn(),
                "ROLE_SERVICE_ADMIN",
                "");

        String vesselTargetJson = "{\"mrn\":\"urn:mrn:mcp:vessel:idp1:typechk" + tag + ":hijack\"}";
        assertEquals(400, mvc.perform(patch("/oidc/api/org/" + org.getMrn() + "/service/" + svc.getMrn() + "/1.0.0/migrate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(vesselTargetJson)
                        .with(authentication(svcAdmin)))
                .andReturn().getResponse().getStatus());

        String orgTargetJson = "{\"mrn\":\"urn:mrn:mcp:org:idp1:typechk" + tag + ":hijack\"}";
        assertEquals(400, mvc.perform(patch("/oidc/api/org/" + org.getMrn() + "/service/" + svc.getMrn() + "/1.0.0/migrate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(orgTargetJson)
                        .with(authentication(svcAdmin)))
                .andReturn().getResponse().getStatus());

        // Confirm original service row was untouched and can still migrate cleanly to a valid :service: MRN
        Service persisted = serviceRepository.findById(svc.getId()).orElseThrow();
        assertEquals(svc.getMrn(), persisted.getMrn());
        assertEquals("1.0.0", persisted.getInstanceVersion());

        String validTargetJson = "{\"mrn\":\"urn:mrn:mcp:service:idp1:typechk" + tag + ":migrated\"}";
        assertEquals(204, mvc.perform(patch("/oidc/api/org/" + org.getMrn() + "/service/" + svc.getMrn() + "/1.0.0/migrate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(validTargetJson)
                        .with(authentication(svcAdmin)))
                .andReturn().getResponse().getStatus());
    }
}
