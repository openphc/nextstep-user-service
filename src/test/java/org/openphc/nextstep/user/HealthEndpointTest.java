package org.openphc.nextstep.user;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.assertj.MockMvcTester;

@SpringBootTest
@ActiveProfiles("dev") // outside dev the service needs real keys and an OTP channel
@AutoConfigureMockMvc
class HealthEndpointTest {

    @Autowired
    MockMvcTester mvc;

    @Test
    void livenessAndReadinessProbesAreUp() {
        for (String probe : new String[] {"liveness", "readiness"}) {
            assertThat(mvc.get().uri("/actuator/health/" + probe))
                    .hasStatusOk()
                    .bodyJson().extractingPath("$.status").isEqualTo("UP");
        }
    }
}
