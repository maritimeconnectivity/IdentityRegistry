/*
 * Copyright 2017 Danish Maritime Authority
 * Copyright 2020 Maritime Connectivity Platform Consortium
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

package net.maritimeconnectivity.identityregistry.controllers;

import io.swagger.v3.oas.annotations.Operation;
import lombok.extern.slf4j.Slf4j;
import net.maritimeconnectivity.identityregistry.exception.McpBasicRestException;
import net.maritimeconnectivity.identityregistry.model.database.Organization;
import net.maritimeconnectivity.identityregistry.model.database.VesselImage;
import net.maritimeconnectivity.identityregistry.model.database.entities.Vessel;
import net.maritimeconnectivity.identityregistry.services.OrganizationService;
import net.maritimeconnectivity.identityregistry.services.VesselServiceImpl;
import net.maritimeconnectivity.identityregistry.utils.ImageUtil;
import net.maritimeconnectivity.identityregistry.utils.MCPIdRegConstants;
import net.maritimeconnectivity.identityregistry.utils.MrnUtil;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import jakarta.servlet.http.HttpServletRequest;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;

@RestController
@RequestMapping(value = {"oidc", "x509"})
@Slf4j
public class VesselImageController {

    private VesselServiceImpl vesselService;
    private OrganizationService organizationService;
    private MrnUtil mrnUtil;

    private Vessel resolveOwnedVessel(HttpServletRequest request, String orgMrn, String vesselMrn) throws McpBasicRestException {
        Organization org = this.organizationService.getOrganizationByMrnNoFilter(orgMrn);
        if (org == null) {
            throw new McpBasicRestException(HttpStatus.NOT_FOUND, MCPIdRegConstants.ORG_NOT_FOUND, request.getServletPath());
        }
        if (!this.mrnUtil.entityMrnCorrespondsToOrgMrn(vesselMrn, org.getMrn())) {
            throw new McpBasicRestException(HttpStatus.BAD_REQUEST, MCPIdRegConstants.MISSING_RIGHTS, request.getServletPath());
        }
        Vessel vessel = this.vesselService.getByMrn(vesselMrn);
        if (vessel == null) {
            throw new McpBasicRestException(HttpStatus.NOT_FOUND, MCPIdRegConstants.VESSEL_NOT_FOUND, request.getServletPath());
        }
        if (!vessel.getIdOrganization().equals(org.getId())) {
            throw new McpBasicRestException(HttpStatus.FORBIDDEN, MCPIdRegConstants.MISSING_RIGHTS, request.getServletPath());
        }
        return vessel;
    }

    /**
     * Creates an image for a vessel
     *
     * @param request
     * @param orgMrn
     * @param vesselMrn
     * @param image
     * @throws McpBasicRestException
     */
    @PostMapping(
            value = "/api/org/{orgMrn}/vessel/{vesselMrn}/vesselImage",
            consumes = {MediaType.IMAGE_PNG_VALUE, MediaType.IMAGE_JPEG_VALUE}
    )
    @Operation(
            description = "Create a new vessel image using POST"
    )
    @PreAuthorize("hasRole('VESSEL_ADMIN') and @accessControlUtil.hasAccessToOrg(#orgMrn, 'VESSEL_ADMIN')")
    public ResponseEntity<?> createVesselImagePost(HttpServletRequest request, @PathVariable String orgMrn, @PathVariable String vesselMrn, @RequestParam("image") MultipartFile image) throws McpBasicRestException {
        Vessel vessel = this.resolveOwnedVessel(request, orgMrn, vesselMrn);
        if (vessel.getImage() != null) {
            throw new McpBasicRestException(HttpStatus.CONFLICT, MCPIdRegConstants.VESSEL_IMAGE_ALREADY_EXISTS, request.getServletPath());
        }
        HttpHeaders headers = new HttpHeaders();
        try {
            this.updateVesselImage(vessel, image.getInputStream());
            vesselService.save(vessel);
            String path = request.getRequestURL().toString();
            headers.setLocation(new URI(path));
        } catch (IOException | DataIntegrityViolationException e) {
            log.error("Unable to create vessel image", e);
            throw new McpBasicRestException(HttpStatus.BAD_REQUEST, MCPIdRegConstants.INVALID_IMAGE, request.getServletPath());
        } catch (URISyntaxException e) {
            log.error("Could not create Location header", e);
        }
        return new ResponseEntity<>(headers, HttpStatus.CREATED);
    }

    /**
     * Creates or updates an image for a vessel
     *
     * @param request
     * @param orgMrn
     * @param vesselMrn
     * @param image
     * @throws McpBasicRestException
     */
    @PutMapping(
            value = "/api/org/{orgMrn}/vessel/{vesselMrn}/vesselImage",
            consumes = {MediaType.IMAGE_PNG_VALUE, MediaType.IMAGE_JPEG_VALUE}
    )
    @Operation(
            description = "Create or update a vessel image using PUT"
    )
    @PreAuthorize("hasRole('VESSEL_ADMIN') and @accessControlUtil.hasAccessToOrg(#orgMrn, 'VESSEL_ADMIN')")
    public ResponseEntity<?> updateVesselImagePut(HttpServletRequest request, @PathVariable String orgMrn, @PathVariable String vesselMrn, @RequestBody byte[] image) throws McpBasicRestException {
        Vessel vessel = this.resolveOwnedVessel(request, orgMrn, vesselMrn);
        try {
            ByteArrayInputStream inputImage = new ByteArrayInputStream(image);
            this.updateVesselImage(vessel, inputImage);
            vesselService.save(vessel);
            return new ResponseEntity<>(HttpStatus.CREATED);
        } catch (IOException e) {
            log.error("Unable to create vessel image", e);
            throw new McpBasicRestException(HttpStatus.BAD_REQUEST, MCPIdRegConstants.INVALID_IMAGE, request.getServletPath());
        }
    }

    /**
     * Returns the image of the vessel given by the ID
     *
     * @param request
     * @param orgMrn
     * @param vesselMrn
     * @return a PNG image
     * @throws McpBasicRestException
     */
    @GetMapping(
            value = "/api/org/{orgMrn}/vessel/{vesselMrn}/vesselImage",
            produces = {MediaType.IMAGE_PNG_VALUE, MediaType.APPLICATION_JSON_VALUE}
    )
    @Operation(
            description = "Get the image of a specified vessel"
    )
    @PreAuthorize("@accessControlUtil.hasAccessToOrg(#orgMrn, null)")
    public ResponseEntity<?> getVesselImage(HttpServletRequest request, @PathVariable String orgMrn, @PathVariable String vesselMrn) throws McpBasicRestException {
        Vessel vessel = this.resolveOwnedVessel(request, orgMrn, vesselMrn);
        if (vessel.getImage() != null) {
            byte[] image = vessel.getImage().getImage();
            return new ResponseEntity<>(image, HttpStatus.OK);
        } else {
            throw new McpBasicRestException(HttpStatus.NOT_FOUND, MCPIdRegConstants.VESSEL_IMAGE_NOT_FOUND, request.getServletPath());
        }
    }

    /**
     * Deletes the image for the vessel given by the ID
     *
     * @param request
     * @param orgMrn
     * @param vesselMrn
     * @throws McpBasicRestException
     */
    @DeleteMapping(
            value = "/api/org/{orgMrn}/vessel/{vesselMrn}/vesselImage"
    )
    @Operation(
            description = "Delete the image of a specified vessel"
    )
    @PreAuthorize("hasRole('VESSEL_ADMIN') and @accessControlUtil.hasAccessToOrg(#orgMrn, 'VESSEL_ADMIN')")
    public ResponseEntity<?> deleteVesselImage(HttpServletRequest request, @PathVariable String orgMrn, @PathVariable String vesselMrn) throws McpBasicRestException {
        Vessel vessel = this.resolveOwnedVessel(request, orgMrn, vesselMrn);
        if (vessel.getImage() != null) {
            vessel.setImage(null);
            this.vesselService.save(vessel);
        }
        return new ResponseEntity<>(HttpStatus.OK);
    }

    private void updateVesselImage(Vessel vessel, InputStream imageInputStream) throws IOException {
        ByteArrayOutputStream newImage = ImageUtil.resize(imageInputStream);
        if (vessel.getImage() != null) {
            vessel.getImage().setImage(newImage.toByteArray());
        } else {
            VesselImage newVesselImage = new VesselImage();
            newVesselImage.setImage(newImage.toByteArray());
            newImage.close();
            newVesselImage.setVessel(vessel);
            vessel.setImage(newVesselImage);
        }
    }

    @Autowired
    public void setVesselService(VesselServiceImpl vesselService) {
        this.vesselService = vesselService;
    }

    @Autowired
    public void setOrganizationService(OrganizationService organizationService) {
        this.organizationService = organizationService;
    }

    @Autowired
    public void setMrnUtil(MrnUtil mrnUtil) {
        this.mrnUtil = mrnUtil;
    }
}
