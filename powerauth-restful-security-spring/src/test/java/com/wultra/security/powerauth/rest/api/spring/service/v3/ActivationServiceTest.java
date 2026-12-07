/*
 * PowerAuth integration libraries for RESTful API applications, examples and
 * related software components
 *
 * Copyright (C) 2026 Wultra s.r.o.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
package com.wultra.security.powerauth.rest.api.spring.service.v3;

import com.wultra.security.powerauth.client.model.request.CommitActivationRequest;
import com.wultra.security.powerauth.client.model.request.v3.CreateActivationRequest;
import com.wultra.security.powerauth.client.model.response.CommitActivationResponse;
import com.wultra.security.powerauth.client.model.response.v3.CreateActivationResponse;
import com.wultra.security.powerauth.client.v3.PowerAuthClient;
import com.wultra.security.powerauth.crypto.lib.encryptor.model.v3.EciesEncryptedRequest;
import com.wultra.security.powerauth.rest.api.model.entity.ActivationType;
import com.wultra.security.powerauth.rest.api.model.request.v3.ActivationLayer1Request;
import com.wultra.security.powerauth.rest.api.model.response.v3.ActivationLayer1Response;
import com.wultra.security.powerauth.rest.api.spring.converter.ActivationContextConverter;
import com.wultra.security.powerauth.rest.api.spring.encryption.EncryptionContext;
import com.wultra.security.powerauth.rest.api.spring.encryption.EncryptionScope;
import com.wultra.security.powerauth.rest.api.spring.exception.PowerAuthActivationException;
import com.wultra.security.powerauth.rest.api.spring.provider.CustomActivationProvider;
import com.wultra.security.powerauth.rest.api.spring.service.HttpCustomizationService;
import com.wultra.security.powerauth.rest.api.spring.service.oidc.OidcActivationContext;
import com.wultra.security.powerauth.rest.api.spring.service.oidc.OidcHandler;
import com.wultra.security.powerauth.rest.api.spring.service.oidc.TokenData;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/**
 * Test for {@link ActivationService} (V3).
 */
@ExtendWith(MockitoExtension.class)
class ActivationServiceTest {

    private static final String APPLICATION_KEY = "AIsOlIghnLztV2np3SANnQ==";
    private static final String APPLICATION_ID = "application-1";
    private static final String ACTIVATION_ID = "e43a5dec-afea-4f17-a92a-3b5c8a4e1b3e";
    private static final String USER_ID = "user-1";

    @Mock
    private PowerAuthClient powerAuthClient;

    @Mock
    private HttpCustomizationService httpCustomizationService;

    @Mock
    private ActivationContextConverter activationContextConverter;

    @Mock
    private OidcHandler oidcHandler;

    @Mock
    private CustomActivationProvider activationProvider;

    @InjectMocks
    private ActivationService tested;

    @BeforeEach
    void setUp() {
        tested.setPowerAuthActivationProvider(activationProvider);
    }

    @Test
    void createActivation_customWithEmptyIdentityAttributes_delegatesToProvider() throws Exception {
        final ActivationLayer1Request request = activationRequest(ActivationType.CUSTOM, Collections.emptyMap());
        stubCustomActivationSuccess();

        final ActivationLayer1Response response = tested.createActivation(request, encryptionContext());

        assertNotNull(response);
        assertEquals("enc-data", response.getActivationData().getEncryptedData());
        verify(activationProvider).lookupUserIdForAttributes(eq(Collections.emptyMap()), any());
        final ArgumentCaptor<CreateActivationRequest> captor = ArgumentCaptor.forClass(CreateActivationRequest.class);
        verify(powerAuthClient).createActivation(captor.capture(), any(), any());
        assertEquals(USER_ID, captor.getValue().getUserId());
        verifyNoInteractions(oidcHandler);
    }

    @Test
    void createActivation_directWithEmptyIdentityAttributes_fallsBackToCustomProvider() throws Exception {
        final ActivationLayer1Request request = activationRequest(ActivationType.DIRECT, Collections.emptyMap());
        stubCustomActivationSuccess();

        final ActivationLayer1Response response = tested.createActivation(request, encryptionContext());

        assertNotNull(response);
        assertEquals("enc-data", response.getActivationData().getEncryptedData());
        verify(activationProvider).lookupUserIdForAttributes(eq(Collections.emptyMap()), any());
        verify(powerAuthClient).createActivation(any(CreateActivationRequest.class), any(), any());
        verifyNoInteractions(oidcHandler);
    }

    @Test
    void createActivation_nullIdentityAttributes_throwsException() {
        for (ActivationType type : ActivationType.values()) {
            final ActivationLayer1Request request = activationRequest(type, null);

            final PowerAuthActivationException ex = assertThrows(
                    PowerAuthActivationException.class,
                    () -> tested.createActivation(request, encryptionContext())
            );
            assertEquals("Identity attributes are missing for activation.", ex.getMessage());
        }
        verifyNoInteractions(powerAuthClient, activationProvider, oidcHandler);
    }

    @Test
    void createActivation_codeWithEmptyIdentityAttributes_throwsException() {
        final ActivationLayer1Request request = activationRequest(ActivationType.CODE, Collections.emptyMap());

        final PowerAuthActivationException ex = assertThrows(
                PowerAuthActivationException.class,
                () -> tested.createActivation(request, encryptionContext())
        );

        assertNotNull(ex.getCause());
        assertInstanceOf(PowerAuthActivationException.class, ex.getCause());
        assertEquals("Activation code is missing", ex.getCause().getMessage());
        verifyNoInteractions(powerAuthClient, activationProvider, oidcHandler);
    }

    @Test
    void createActivation_customWithEmptyIdentityAttributesAndProviderRejects_throwsException() throws Exception {
        final ActivationLayer1Request request = activationRequest(ActivationType.CUSTOM, Collections.emptyMap());
        when(activationProvider.lookupUserIdForAttributes(eq(Collections.emptyMap()), any()))
                .thenThrow(new PowerAuthActivationException("Required identity attribute missing"));

        assertThrows(PowerAuthActivationException.class, () -> tested.createActivation(request, encryptionContext()));
        verifyNoInteractions(powerAuthClient, oidcHandler);
    }

    @Test
    void createActivation_directOidc_delegatesToOidcHandler() throws Exception {
        final ActivationLayer1Request request = activationRequest(ActivationType.DIRECT, Map.of(
                "method", "oidc",
                "providerId", "provider-1",
                "code", "auth-code",
                "nonce", "nonce-1",
                "codeVerifier", "verifier-1"
        ));
        when(oidcHandler.issueToken(any(OidcActivationContext.class)))
                .thenReturn(TokenData.builder().userId(USER_ID).claims(Collections.emptyMap()).build());
        when(powerAuthClient.createActivation(any(CreateActivationRequest.class), any(), any()))
                .thenReturn(createActivationResponse());
        when(powerAuthClient.commitActivation(any(CommitActivationRequest.class), any(), any()))
                .thenReturn(new CommitActivationResponse());

        final ActivationLayer1Response response = tested.createActivation(request, encryptionContext());

        assertNotNull(response);
        verify(oidcHandler).issueToken(any(OidcActivationContext.class));
        verifyNoInteractions(activationProvider);
    }

    private void stubCustomActivationSuccess() throws Exception {
        when(activationProvider.lookupUserIdForAttributes(eq(Collections.emptyMap()), any())).thenReturn(USER_ID);
        when(activationProvider.processCustomActivationAttributes(any(), eq(ACTIVATION_ID), eq(USER_ID), eq(APPLICATION_ID), eq(ActivationType.CUSTOM), any()))
                .thenReturn(Collections.emptyMap());
        when(activationProvider.getActivationFlags(any(), any(), eq(ACTIVATION_ID), eq(USER_ID), eq(APPLICATION_ID), eq(ActivationType.CUSTOM), any()))
                .thenReturn(Collections.emptyList());
        when(powerAuthClient.createActivation(any(CreateActivationRequest.class), any(), any()))
                .thenReturn(createActivationResponse());
    }

    private static CreateActivationResponse createActivationResponse() {
        final CreateActivationResponse response = new CreateActivationResponse();
        response.setActivationId(ACTIVATION_ID);
        response.setApplicationId(APPLICATION_ID);
        response.setEncryptedData("enc-data");
        response.setMac("mac");
        response.setNonce("nonce");
        response.setTimestamp(123456789L);
        return response;
    }

    private static ActivationLayer1Request activationRequest(final ActivationType type, final Map<String, String> identityAttributes) {
        final ActivationLayer1Request request = new ActivationLayer1Request();
        request.setType(type);
        request.setIdentityAttributes(identityAttributes);
        request.setActivationData(new EciesEncryptedRequest());
        return request;
    }

    private static EncryptionContext encryptionContext() {
        return new EncryptionContext(APPLICATION_KEY, null, "3.3", null, EncryptionScope.APPLICATION_SCOPE);
    }

}
