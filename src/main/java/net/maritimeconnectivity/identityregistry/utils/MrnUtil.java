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

import lombok.Getter;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import net.maritimeconnectivity.identityregistry.exception.InvalidMrnException;
import net.maritimeconnectivity.identityregistry.model.database.CertificateModel;
import net.maritimeconnectivity.identityregistry.model.database.Organization;
import net.maritimeconnectivity.identityregistry.model.database.entities.Device;
import net.maritimeconnectivity.identityregistry.model.database.entities.EntityModel;
import net.maritimeconnectivity.identityregistry.model.database.entities.MMS;
import net.maritimeconnectivity.identityregistry.model.database.entities.Service;
import net.maritimeconnectivity.identityregistry.model.database.entities.User;
import net.maritimeconnectivity.identityregistry.model.database.entities.Vessel;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Utility class to validate and extract certain info from MRNs
 */
@Component
@Slf4j
public class MrnUtil {

    public final Pattern mrnPattern = Pattern.compile("^urn:mrn:([a-z0-9]([a-z0-9]|-){0,20}[a-z0-9]):([a-z0-9][-a-z0-9]{0,20}[a-z0-9]):((([-._a-z0-9]|~)|%[0-9a-f][0-9a-f]|([!$&'()*+,;=])|:|@)((([-._a-z0-9]|~)|%[0-9a-f][0-9a-f]|([!$&'()*+,;=])|:|@)|/)*)((\\?\\+((([-._a-z0-9]|~)|%[0-9a-f][0-9a-f]|([!$&'()*+,;=])|:|@)((([-._a-z0-9]|~)|%[0-9a-f][0-9a-f]|([!$&'()*+,;=])|:|@)|/|\\?)*))?(\\?=((([-._a-z0-9]|~)|%[0-9a-f][0-9a-f]|([!$&'()*+,;=])|:|@)((([-._a-z0-9]|~)|%[0-9a-f][0-9a-f]|([!$&'()*+,;=])|:|@)|/|\\?)*))?)?(#(((([-._a-z0-9]|~)|%[0-9a-f][0-9a-f]|([!$&'()*+,;=])|:|@)|/|\\?)*))?$", Pattern.CASE_INSENSITIVE);
    public final Pattern mcpMrnPattern = Pattern.compile("^urn:mrn:mcp:(entity|mir|mms|msr|(device|org|user|vessel|service)):([a-z]{2}|([a-z0-9\\-._~]|%[0-9a-f][0-9a-f]){3,22}):([a-z0-9\\-._~]|%[0-9a-f][0-9a-f]|[!$&'()*+,;=:@])(([a-z0-9\\-._~]|%[0-9a-f][0-9a-f]|[!$&'()*+,;=:@])|/)*$", Pattern.CASE_INSENSITIVE);

    @Getter
    @Setter
    @Value("${net.maritimeconnectivity.idreg.ip-id}")
    private String ipId;

    public String getOrgShortNameFromOrgMrn(String orgMrn) throws InvalidMrnException {
        List<String> mrnSplit = List.of(orgMrn.split(":"));
        if (!mcpMrnPattern.matcher(orgMrn).matches()) {
            throw new InvalidMrnException(MCPIdRegConstants.MRN_IS_NOT_VALID);
        }
        return String.join(":", mrnSplit.subList(5, mrnSplit.size()));
    }

    public Pattern getOrgMrnPrefixPattern(String orgMrn) throws InvalidMrnException {
        if (orgMrn == null || !mcpMrnPattern.matcher(orgMrn).matches()) {
            throw new InvalidMrnException(MCPIdRegConstants.MRN_IS_NOT_VALID);
        }
        String[] split = orgMrn.split(":", -1);
        if (split.length < 6 || !(split[3].equalsIgnoreCase("org") || split[3].equalsIgnoreCase("entity"))) {
            throw new InvalidMrnException(MCPIdRegConstants.MRN_IS_NOT_VALID);
        }
        StringBuilder regex = new StringBuilder("^urn:mrn:mcp:(entity|mir|mms|msr|device|org|user|vessel|service):");
        for (int i = 4; i < split.length; i++) {
            regex.append(Pattern.quote(split[i])).append(":");
        }
        return Pattern.compile(regex.toString(), Pattern.CASE_INSENSITIVE);
    }

    public boolean entityMrnCorrespondsToOrgMrn(String entityMrn, String orgMrn) {
        if (entityMrn == null || orgMrn == null) {
            return false;
        }
        if (!mcpMrnPattern.matcher(orgMrn).matches() || !mcpMrnPattern.matcher(entityMrn).matches()) {
            log.debug("Invalid MRN provided: entity={}, org={}", entityMrn, orgMrn);
            return false;
        }
        String[] orgParts = orgMrn.split(":", -1);
        String[] entityParts = entityMrn.split(":", -1);
        if (orgParts.length < 6 || entityParts.length <= orgParts.length) {
            return false;
        }
        if (!(orgParts[3].equalsIgnoreCase("org") || orgParts[3].equalsIgnoreCase("entity"))) {
            return false;
        }
        for (int i = 0; i < orgParts.length; i++) {
            if (i == 3) {
                continue;
            }
            if (!entityParts[i].equalsIgnoreCase(orgParts[i])) {
                return false;
            }
        }
        for (int i = orgParts.length; i < entityParts.length; i++) {
            if (!entityParts[i].isEmpty()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns all strictly longer candidate organization MRNs (both {@code org} and {@code entity} types,
     * lowercased, bounded by the 255-character {@code organizations.mrn} column width) that claim either
     * a prefix of {@code entityMrn} or its exact segment sequence.
     */
    public List<String> getMoreSpecificOrgMrnCandidates(String entityMrn, String orgMrn) {
        if (!entityMrnCorrespondsToOrgMrn(entityMrn, orgMrn)) {
            return List.of();
        }
        String[] orgParts = orgMrn.split(":", -1);
        String[] entityParts = entityMrn.split(":", -1);
        List<String> candidates = new ArrayList<>();
        for (int end = orgParts.length + 1; end <= entityParts.length; end++) {
            String suffix = String.join(":", Arrays.copyOfRange(entityParts, 4, end)).toLowerCase(Locale.ROOT);
            String orgCandidate = "urn:mrn:mcp:org:" + suffix;
            String entityCandidate = "urn:mrn:mcp:entity:" + suffix;
            if (orgCandidate.length() > 255 && entityCandidate.length() > 255) {
                break;
            }
            if (orgCandidate.length() <= 255 && mcpMrnPattern.matcher(orgCandidate).matches()) {
                candidates.add(orgCandidate);
            }
            if (entityCandidate.length() <= 255 && mcpMrnPattern.matcher(entityCandidate).matches()) {
                candidates.add(entityCandidate);
            }
        }
        return candidates;
    }

    public boolean isNotMrnEmpty(String mrn) {
        return (mrn != null) && !(mrn.trim().isEmpty());
    }

    public boolean validateMrn(String mrn) {
        return isNotMrnEmpty(mrn) && mrnPattern.matcher(mrn).matches();
    }

    public boolean validateMCPMrn(String mrn) throws InvalidMrnException {
        if (validateMrn(mrn) && mcpMrnPattern.matcher(mrn).matches()) {
            String[] parts = mrn.split(":");
            if (parts.length < 6) {
                throw new InvalidMrnException(MCPIdRegConstants.MRN_IS_NOT_VALID);
            }
            if (!parts[4].equals(ipId)) {
                throw new InvalidMrnException("MCP MRN does not contain the correct identity provider ID: " + ipId);
            }
            return true;
        }
        return false;
    }

    public boolean isEntityTypeValid(CertificateModel entity) {
        if (entity instanceof Organization org) {
            String entityType = getEntityType(org.getMrn());
            return entityType.equalsIgnoreCase("entity") || entityType.equalsIgnoreCase("org");
        }
        if (entity instanceof EntityModel entityModel) {
            String entityType = getEntityType(entityModel.getMrn());
            if (entityType.equalsIgnoreCase("entity")) {
                return true;
            }
            return switch (entityModel) {
                case Device ignored -> entityType.equalsIgnoreCase("device");
                case MMS ignored -> entityType.equalsIgnoreCase("mms");
                case Service ignored -> entityType.equalsIgnoreCase("service");
                case User ignored -> entityType.equalsIgnoreCase("user");
                case Vessel ignored -> entityType.equalsIgnoreCase("vessel");
                default -> false;
            };
        }
        return false;
    }

    public String getEntityType(String mrn) {
        String[] parts = mrn.split(":");
        if (parts.length < 6)
            return "";
        return parts[3];
    }

    /**
     * Get MRN prefix. Would be 'urn:mrn:mcl' for 'urn:mrn:mcl:org:dma', and 'urn:mrn:stm' for 'urn:mrn:stm:user:sma:user42'
     *
     * @param mrn the MRN to get the prefix for
     * @return the prefix of the given MRN
     */
    public String getMrnPrefix(String mrn) {
        // mrn always starts with 'urn:mrn:<sub-namespace>'
        int prefixEnd = mrn.indexOf(':', 8);
        return mrn.substring(0, prefixEnd);
    }

}
