package ca.uhn.fhir.jpa.starter.security;

import ca.uhn.fhir.jpa.api.dao.IFhirResourceDaoPatient;
import ca.uhn.fhir.rest.api.server.SystemRequestDetails;

import org.hl7.fhir.r4.model.Patient;

import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

@Component
public class PatientDataSeeder {

    private final IFhirResourceDaoPatient<Patient> patientDao;

    public PatientDataSeeder(
            IFhirResourceDaoPatient<Patient> patientDao) {
        this.patientDao = patientDao;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void seedPatients() {

        SystemRequestDetails request =
                new SystemRequestDetails();

        Patient alice = new Patient();
        alice.setId("Patient/P101");
        alice.setActive(true);
        alice.addName()
                .setFamily("Smith")
                .addGiven("Alice");
        alice.getMeta()
       		.addSecurity()
       	        .setSystem("http://terminology.hl7.org/CodeSystem/v3-Confidentiality")
                .setCode("N")
                .setDisplay("normal");

        patientDao.update(alice, request);

        Patient bob = new Patient();
        bob.setId("Patient/P102");
        bob.setActive(true);
        bob.addName()
                .setFamily("Brown")
                .addGiven("Bob");

        bob.getMeta()
               .addSecurity()
               .setSystem("http://terminology.hl7.org/CodeSystem/v3-Confidentiality")
               .setCode("R")
               .setDisplay("restricted");

        patientDao.update(bob, request);
    }
}