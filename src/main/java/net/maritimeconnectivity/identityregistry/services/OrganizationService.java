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
package net.maritimeconnectivity.identityregistry.services;

import net.maritimeconnectivity.identityregistry.model.database.Organization;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import java.util.Collection;

public interface OrganizationService extends BaseService<Organization> {
    Organization getOrganizationByMrn(String mrn);

    Organization getOrganizationById(Long id);

    Organization getOrganizationByMrnDisregardApproved(String mrn);

    // Does not filter sensitive data from the result!
    Organization getOrganizationByMrnNoFilter(String mrn);

    // Does not filter sensitive data from the result!
    Organization getOrganizationByIdNoFilter(Long id);

    Page<Organization> getUnapprovedOrganizations(Pageable page);

    Page<Organization> listAllPage(Pageable pageable);

    boolean existsByMrn(String mrn);

    boolean existsApprovedByMrnIn(Collection<String> mrns);
}
