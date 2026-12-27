package forensicx.comptes;

import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.OTPFormAuthenticatorFactory;
import org.keycloak.models.KeycloakSession;

public class CodeOuAppareilFactory extends OTPFormAuthenticatorFactory {
    private static final CodeOuAppareil UNIQUE = new CodeOuAppareil();

    @Override
    public String getId() {
        return "forensicx-code-ou-appareil";
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return UNIQUE;
    }

    @Override
    public String getDisplayType() {
        return "Code, sauf appareil de confiance";
    }

    @Override
    public String getHelpText() {
        return "Demande le code à usage unique, sauf sur un appareil retenu depuis moins de 30 jours.";
    }
}
