/*
 * Copyright 2017 Danish Maritime Authority.
 * Copyright 2020 Maritime Connectivity Platform Consortium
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
package net.maritimeconnectivity.identityregistry.utils;

import net.maritimeconnectivity.identityregistry.exception.InvalidMrnException;
import net.maritimeconnectivity.identityregistry.model.database.entities.Device;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.context.web.WebAppConfiguration;

import static org.springframework.test.util.AssertionErrors.assertEquals;
import static org.springframework.test.util.AssertionErrors.assertFalse;
import static org.springframework.test.util.AssertionErrors.assertTrue;


@ExtendWith(SpringExtension.class)
@SpringBootTest
@ContextConfiguration
@WebAppConfiguration
@ActiveProfiles("test")
class MrnUtilsTests {

    @Autowired
    private MrnUtil mrnUtil;

    @MockitoBean
    JwtDecoder jwtDecoder;

    @Test
    void extractOrgShortnameFromOrgMRN1() throws InvalidMrnException {
        String orgMrn = "urn:mrn:mcp:org:idp1:dma";
        String ret = mrnUtil.getOrgShortNameFromOrgMrn(orgMrn);
        assertEquals("Org shortname should be 'dma'", "dma", ret);
    }

    @Test
    void extractOrgShortnameFromOrgMRN2() throws InvalidMrnException {
        String orgMrn = "urn:mrn:mcp:org:idp1:dfds@bimco";
        String ret = mrnUtil.getOrgShortNameFromOrgMrn(orgMrn);
        assertEquals("Org shortname should be 'dfds@bimco'", "dfds@bimco", ret);
    }

    @Test
    void extractOrgShortnameFromOrgMRN3() throws InvalidMrnException {
        String orgMrn = "urn:mrn:mcp:org:idp1:org1:test";
        String ret = mrnUtil.getOrgShortNameFromOrgMrn(orgMrn);
        assertEquals("Org shortname should be 'org1:test'", "org1:test", ret);
    }

    @Test
    void validateEntityMrnIsInOrg() {
        String orgMrn = "urn:mrn:mcp:org:idp1:org1:test";
        String entityMrn = "urn:mrn:mcp:entity:idp1:org1:test:entity1";
        assertTrue("Entity should be in org", mrnUtil.entityMrnCorrespondsToOrgMrn(entityMrn, orgMrn));
    }

    @Test
    void validateEntityMrnIsNotInOrg() {
        String orgMrn = "urn:mrn:mcp:org:idp1:org1:test";
        String entityMrn = "urn:mrn:mcp:entity:idp1:org2:test:entity1";
        assertFalse("Entity should not be in org", mrnUtil.entityMrnCorrespondsToOrgMrn(entityMrn, orgMrn));
    }

    @Test
    void validateEntityMrnRejectsOrgPrefixCollision() {
        assertFalse("Prefix-colliding org must not match",
                mrnUtil.entityMrnCorrespondsToOrgMrn("urn:mrn:mcp:vessel:idp1:dma-dk:patrol1", "urn:mrn:mcp:org:idp1:dma"));
        assertFalse("Prefix-colliding org with digits must not match",
                mrnUtil.entityMrnCorrespondsToOrgMrn("urn:mrn:mcp:user:idp1:dma2:alice", "urn:mrn:mcp:org:idp1:dma"));
    }

    @Test
    void validateEntityMrnEscapesRegexMetacharacters() {
        assertFalse("Dot in org MRN must be matched literally",
                mrnUtil.entityMrnCorrespondsToOrgMrn("urn:mrn:mcp:service:idp1:dma-dk:s124", "urn:mrn:mcp:org:idp1:dma.dk"));
        assertTrue("Exact DNS-style org MRN must still match",
                mrnUtil.entityMrnCorrespondsToOrgMrn("urn:mrn:mcp:service:idp1:dma.dk:s124", "urn:mrn:mcp:org:idp1:dma.dk"));
        assertFalse("Single-dot org MRN must not match other orgs",
                mrnUtil.entityMrnCorrespondsToOrgMrn("urn:mrn:mcp:service:idp1:uscg:navwarn", "urn:mrn:mcp:org:idp1:."));
        assertTrue("Unbalanced parenthesis in org MRN must not throw PatternSyntaxException",
                mrnUtil.entityMrnCorrespondsToOrgMrn("urn:mrn:mcp:service:idp1:org(1:s1", "urn:mrn:mcp:org:idp1:org(1"));
    }

    @Test
    void validateEntityMrnRejectsTrailingColonAndNulls() {
        assertFalse("Trailing colon without entity suffix must be rejected",
                mrnUtil.entityMrnCorrespondsToOrgMrn("urn:mrn:mcp:service:idp1:dma:", "urn:mrn:mcp:org:idp1:dma"));
        assertFalse("Null entity MRN must be rejected",
                mrnUtil.entityMrnCorrespondsToOrgMrn(null, "urn:mrn:mcp:org:idp1:dma"));
        assertFalse("Null org MRN must be rejected",
                mrnUtil.entityMrnCorrespondsToOrgMrn("urn:mrn:mcp:service:idp1:dma:s1", null));
    }

    @Test
    void getMoreSpecificOrgMrnCandidatesDetectsNestedOrgPrefixes() {
        java.util.List<String> exactChild = mrnUtil.getMoreSpecificOrgMrnCandidates(
                "urn:mrn:mcp:vessel:idp1:org1:x", "urn:mrn:mcp:org:idp1:org1");
        assertEquals("Single-level entity must still check exact-length child org collision", java.util.List.of(
                "urn:mrn:mcp:org:idp1:org1:x",
                "urn:mrn:mcp:entity:idp1:org1:x"), exactChild);

        java.util.List<String> nested = mrnUtil.getMoreSpecificOrgMrnCandidates(
                "urn:mrn:mcp:vessel:idp1:org1:TEST:x", "urn:mrn:mcp:org:idp1:org1");
        assertEquals("Single nested child org candidates must match", java.util.List.of(
                "urn:mrn:mcp:org:idp1:org1:test",
                "urn:mrn:mcp:entity:idp1:org1:test",
                "urn:mrn:mcp:org:idp1:org1:test:x",
                "urn:mrn:mcp:entity:idp1:org1:test:x"), nested);

        java.util.List<String> trailingColon = mrnUtil.getMoreSpecificOrgMrnCandidates(
                "urn:mrn:mcp:vessel:idp1:org1:test:", "urn:mrn:mcp:org:idp1:org1");
        assertEquals("Trailing-colon child namespace boundary must also produce child org candidates", java.util.List.of(
                "urn:mrn:mcp:org:idp1:org1:test",
                "urn:mrn:mcp:entity:idp1:org1:test",
                "urn:mrn:mcp:org:idp1:org1:test:",
                "urn:mrn:mcp:entity:idp1:org1:test:"), trailingColon);

        java.util.List<String> multiNested = mrnUtil.getMoreSpecificOrgMrnCandidates(
                "urn:mrn:mcp:service:idp1:org1:test:sub:s1", "urn:mrn:mcp:org:idp1:org1");
        assertEquals("Multi-level nested child org candidates must match", java.util.List.of(
                "urn:mrn:mcp:org:idp1:org1:test",
                "urn:mrn:mcp:entity:idp1:org1:test",
                "urn:mrn:mcp:org:idp1:org1:test:sub",
                "urn:mrn:mcp:entity:idp1:org1:test:sub",
                "urn:mrn:mcp:org:idp1:org1:test:sub:s1",
                "urn:mrn:mcp:entity:idp1:org1:test:sub:s1"), multiNested);

        assertTrue("Non-matching org MRN should return no candidates",
                mrnUtil.getMoreSpecificOrgMrnCandidates("urn:mrn:mcp:vessel:idp1:org2:test:x", "urn:mrn:mcp:org:idp1:org1").isEmpty());
    }

    @Test
    void validatingServiceInstanceMRN1() throws InvalidMrnException {
        String userMrn = "urn:mrn:mcp:service:idp1:dma:instance:nw-nm-design:nw-nm-prod";
        boolean ret = mrnUtil.validateMCPMrn(userMrn);
        assertTrue("Service MRN should be valid", ret);
    }

    @Test
    void validatingOrgMRN1() throws InvalidMrnException {
        String orgMrn = "urn:mrn:mcp:org:idp1:dma";
        boolean ret = mrnUtil.validateMCPMrn(orgMrn);
        assertTrue("Org MRN should be valid", ret);
    }

    @Test
    void validatingOrgMRN2() {
        String orgMrn = "urn:x-mrn:mcl:org:dma";
        boolean result = mrnUtil.validateMrn(orgMrn);
        assertFalse("The MRN should not be valid", result);
    }

    @Test
    void validatingOrgMRN3() throws InvalidMrnException {
        String orgMrn = "urn:mrn:mcp:entity:idp1:org1";
        boolean result = mrnUtil.validateMCPMrn(orgMrn);
        assertTrue("Org MRN should be valid", result);
    }

    @Test
    void validatingVesselMRN1() throws InvalidMrnException {
        String vesselMrn = "urn:mrn:mcp:vessel:idp1:dma:poul-loewenoern";
        boolean ret = mrnUtil.validateMCPMrn(vesselMrn);
        assertTrue("Vessel MRN should be valid", ret);
    }

    @Test
    void validatingVesselMRN2() {
        // Invalid mrn - special characters like "ø" are not allowed
        String vesselMrn = "urn:mrn:mcp:vessel:idp1:dma:poul-løwenørn";
        boolean result = mrnUtil.validateMrn(vesselMrn);
        assertFalse("The MRN should not be valid", result);
    }

    @Test
    void validatingVesselMRN3() throws InvalidMrnException {
        String vesselMrn = "urn:mrn:mcp:entity:idp1:dma:poul-loewenoern";
        boolean ret = mrnUtil.validateMCPMrn(vesselMrn);
        assertTrue("Vessel MRN should be valid", ret);
    }

    @Test
    void extractPrefixFromMRN() {
        String userMrn = "urn:mrn:mcl:service:instance:dma:nw-nm-prod";
        String prefix = mrnUtil.getMrnPrefix(userMrn);
        assertEquals("Prefix should be 'urn:mrn:mcl'", "urn:mrn:mcl", prefix);
    }

    @Test
    void extractPrefixFromMRN2() {
        String userMrn = "urn:mrn:iala:device:iala:device6";
        String prefix = mrnUtil.getMrnPrefix(userMrn);
        assertEquals("Prefix should be 'urn:mrn:iala'", "urn:mrn:iala", prefix);
    }

    @Test
    void checkDeviceWithWrongEntityTypeInMrn() {
        Device device = new Device();
        device.setMrn("urn:mrn:mcp:user:idp1:dma:secretary:bob");
        boolean valid = mrnUtil.isEntityTypeValid(device);
        assertFalse("Entity type validation should have failed", valid);
    }

    @Test
    void checkDeviceWithEntityTypeInMrn() throws InvalidMrnException {
        Device device = new Device();
        device.setMrn("urn:mrn:mcp:entity:idp1:org1:device1");
        boolean valid = mrnUtil.isEntityTypeValid(device);
        assertTrue("Entity type validation should be valid", valid);
        assertTrue("Device MRN should be a valid MCP MRN", mrnUtil.validateMCPMrn(device.getMrn()));
    }

}
