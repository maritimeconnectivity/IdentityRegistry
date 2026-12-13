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

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import net.maritimeconnectivity.identityregistry.model.database.Organization;
import net.maritimeconnectivity.identityregistry.model.database.entities.Service;
import net.maritimeconnectivity.identityregistry.repositories.ServiceRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;

@org.springframework.stereotype.Service
public class ServiceServiceImpl extends EntityServiceImpl<Service> implements ServiceService {

    private ServiceRepository serviceRepository;
    private OrganizationService organizationService;

    @PersistenceContext
    private EntityManager entityManager;

    @Autowired
    public void setServiceRepository(ServiceRepository serviceRepository) {
        this.serviceRepository = serviceRepository;
    }

    @Lazy
    @Autowired
    public void setOrganizationService(OrganizationService organizationService) {
        this.organizationService = organizationService;
    }

    private boolean isAuthorizedForService(Service service) {
        if (accessControlUtil == null) {
            return false;
        }
        if (accessControlUtil.hasRole("SITE_ADMIN")) {
            return true;
        }
        if (!isAuthorized() || service == null || service.getIdOrganization() == null || organizationService == null) {
            return false;
        }
        Organization org = organizationService.getOrganizationByIdNoFilter(service.getIdOrganization());
        return org != null && accessControlUtil.hasAccessToOrg(org.getMrn(), "ORG_ADMIN");
    }

    private void detachIfManaged(Service service) {
        if (entityManager != null && service != null && entityManager.contains(service)) {
            entityManager.detach(service);
        }
    }

    @Override
    protected Service filterResult(Service data) {
        if (data != null && data.hasSensitiveFields() && !isAuthorizedForService(data)) {
            detachIfManaged(data);
            data.clearSensitiveFields();
        }
        return data;
    }

    @Override
    protected Iterable<Service> filterIterable(Iterable<Service> data) {
        if (data == null) {
            return null;
        }
        for (Service service : data) {
            filterResult(service);
        }
        return data;
    }

    @Override
    public void filterServices(Collection<Service> services) {
        if (services != null && !services.isEmpty()) {
            filterIterable(services);
        }
    }

    @Override
    public Page<Service> listPageFromOrg(Long orgId, Pageable pageable) {
        Page<Service> ret = serviceRepository.findByidOrganization(orgId, pageable);
        return this.filterResult(ret);
    }

    @Override
    public List<Service> listAllFromOrg(Long id) {
        List<Service> ret = serviceRepository.findByidOrganization(id);
        return this.filterResult(ret);
    }

    @Override
    public Service getServiceByMrnAndVersion(String mrn, String version) {
        return this.filterResult(serviceRepository.getByMrnIgnoreCaseAndInstanceVersion(mrn, version));
    }

    @Override
    public Service getServiceByMrnAndVersionNoFilter(String mrn, String version) {
        return serviceRepository.getByMrnIgnoreCaseAndInstanceVersion(mrn, version);
    }

    @Override
    public Page<Service> getServicesByMrnPrefix(String mrn, Pageable pageable) {
        String prefixWithColon = mrn.endsWith(":") ? mrn : mrn + ":";
        Page<Service> ret = serviceRepository.findByMrnIgnoreCaseOrMrnStartingWithIgnoreCase(mrn, prefixWithColon, pageable);
        return this.filterResult(ret);
    }

    @Override
    public Page<Service> getServicesByMrnPrefix(Long orgId, String mrn, Pageable pageable) {
        String prefixWithColon = mrn.endsWith(":") ? mrn : mrn + ":";
        Page<Service> ret = serviceRepository
                .findByIdOrganizationAndMrnIgnoreCaseOrIdOrganizationAndMrnStartingWithIgnoreCase(
                        orgId, mrn, orgId, prefixWithColon, pageable);
        return this.filterResult(ret);
    }

    @Override
    public List<Service> getServicesByMrnPrefix(String mrn) {
        String prefixWithColon = mrn.endsWith(":") ? mrn : mrn + ":";
        List<Service> services = serviceRepository.findByMrnIgnoreCaseOrMrnStartingWithIgnoreCase(mrn, prefixWithColon);
        return this.filterResult(services);
    }

    @Override
    public Service getNewestServiceByMrnPrefix(String mrn) {
        List<Service> services = serviceRepository.findByMrnIgnoreCase(mrn);
        if (services.size() == 1) {
            return this.filterResult(services.getFirst());
        }

        services = getServicesByMrnPrefix(mrn);
        return selectNewestChildService(mrn, services);
    }

    @Override
    public Service getNewestServiceByMrnPrefix(Long orgId, String mrn) {
        String prefixWithColon = mrn.endsWith(":") ? mrn : mrn + ":";
        List<Service> services = serviceRepository
                .findByIdOrganizationAndMrnIgnoreCaseOrIdOrganizationAndMrnStartingWithIgnoreCase(
                        orgId, mrn, orgId, prefixWithColon);
        services = this.filterResult(services);
        return selectNewestChildService(mrn, services);
    }

    private Service selectNewestChildService(String mrn, List<Service> services) {
        if (services == null || services.isEmpty()) {
            return null;
        }
        if (services.size() == 1) {
            return services.getFirst();
        }
        int mrnSplitLength = mrn.split(":", -1).length;
        List<Service> directChildren = services.stream()
                .filter(s -> s.getMrn().split(":", -1).length == mrnSplitLength + 1)
                .sorted(Comparator.comparing(Service::getCreatedAt))
                .toList();
        return directChildren.isEmpty() ? null : directChildren.getFirst();
    }

    @Transactional
    @Override
    public void deleteByOrg(Long id) {
        serviceRepository.deleteByidOrganization(id);
    }

    @Override
    @Transactional
    public Service save(Service service) {
        return serviceRepository.save(service);
    }

    @Override
    @Transactional
    public void delete(Long id) {
        serviceRepository.deleteById(id);
    }

    @Override
    public Service getById(Long id) {
        Optional<Service> ret = serviceRepository.findById(id);
        return filterResult(ret.orElse(null));
    }

    @Override
    public Service getByMrn(String mrn) {
        return getServiceByMrnAndVersion(mrn, null);
    }

    @Override
    public Service getByMrnNoFilter(String mrn) {
        return getServiceByMrnAndVersionNoFilter(mrn, null);
    }

    @Override
    public boolean existsByMrn(String mrn) {
        return serviceRepository.existsByMrnIgnoreCase(mrn);
    }
}

