package forensicx.comptes;

import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Collectors;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.FlowStatus;
import org.keycloak.authentication.authenticators.browser.OTPFormAuthenticator;
import org.keycloak.common.util.SecretGenerator;
import org.keycloak.common.util.Time;
import org.keycloak.credential.CredentialModel;
import org.keycloak.device.DeviceRepresentationProvider;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.Constants;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.representations.account.DeviceRepresentation;
import org.keycloak.util.JsonSerialization;

/**
 * Le code à usage unique de Keycloak, sauf sur un appareil auquel la personne a fait confiance.
 *
 * <p>Le mot de passe est toujours vérifié avant. Le navigateur garde un secret tiré au hasard ; le
 * serveur n'en garde que l'empreinte, comme moyen de connexion du compte : réinitialiser le compte
 * l'efface donc avec le reste. Au moindre doute, le code est demandé.
 */
public class CodeOuAppareil extends OTPFormAuthenticator {
    static final String TYPE = "forensicx-appareil";
    static final Duration DUREE = Duration.ofDays(30);
    private static final String ADMINISTRATEUR = "administrateur";
    private static final String CASE = "confiance";
    private static final Logger JOURNAL = Logger.getLogger(CodeOuAppareil.class);

    /** Lu par le service d'administration. {@code acces} change avec le mot de passe ou le code. */
    public record Confiance(String nom, long expire, String acces) {}

    @Override
    public void authenticate(AuthenticationFlowContext contexte) {
        if (reconnu(contexte)) {
            contexte.getEvent().detail("appareil", "reconnu");
            contexte.success();
            return;
        }
        super.authenticate(contexte);
    }

    @Override
    public void action(AuthenticationFlowContext contexte) {
        super.action(contexte);
        if (contexte.getStatus() == FlowStatus.SUCCESS && coche(contexte) && permis(contexte)) {
            retenir(contexte);
        }
    }

    @Override
    protected Response createLoginForm(LoginFormsProvider formulaire) {
        return formulaire.createForm("code-ou-appareil.ftl");
    }

    @Override
    protected Response challenge(AuthenticationFlowContext contexte, String erreur, String champ) {
        contexte.form()
                .setAttribute("confiancePermise", permis(contexte))
                .setAttribute("confianceCochee", coche(contexte));
        return super.challenge(contexte, erreur, champ);
    }

    private static boolean coche(AuthenticationFlowContext contexte) {
        return contexte.getHttpRequest().getDecodedFormParameters().containsKey(CASE);
    }

    private static boolean permis(AuthenticationFlowContext contexte) {
        RealmModel royaume = contexte.getRealm();
        RoleModel administrateur = royaume.getRole(ADMINISTRATEUR);
        return administrateur == null || !contexte.getUser().hasRole(administrateur);
    }

    private static boolean reconnu(AuthenticationFlowContext contexte) {
        UserModel personne = contexte.getUser();
        Cookie temoin =
                contexte.getHttpRequest().getHttpHeaders().getCookies().get(nomTemoin(personne));
        if (temoin == null
                || changeUnAcces(contexte)
                || !permis(contexte)
                || !aUnCode(personne)) {
            return false;
        }
        String[] parties = temoin.getValue().split("\\.", 2);
        if (parties.length != 2) {
            return false;
        }
        CredentialModel appareil =
                personne.credentialManager().getStoredCredentialById(parties[0]);
        if (appareil == null || !TYPE.equals(appareil.getType())) {
            return false;
        }
        try {
            Confiance c = JsonSerialization.readValue(appareil.getCredentialData(), Confiance.class);
            return MessageDigest.isEqual(
                            octets(empreinte(parties[1])), octets(appareil.getSecretData()))
                    && Time.currentTimeMillis() < c.expire()
                    && acces(personne).equals(c.acces());
        } catch (Exception e) {
            JOURNAL.warn("Appareil de confiance illisible : le code est demandé", e);
            return false;
        }
    }

    /** Changer de mot de passe ou de téléphone demande le code, même ici. */
    private static boolean changeUnAcces(AuthenticationFlowContext contexte) {
        return contexte.getAuthenticationSession().getClientNote(Constants.KC_ACTION) != null;
    }

    private static void retenir(AuthenticationFlowContext contexte) {
        UserModel personne = contexte.getUser();
        String secret = SecretGenerator.getInstance().randomString(43);
        try {
            oublierPerimes(personne);
            CredentialModel appareil = new CredentialModel();
            appareil.setType(TYPE);
            appareil.setCreatedDate(Time.currentTimeMillis());
            appareil.setSecretData(empreinte(secret));
            // Keycloak refuse deux moyens de connexion du même nom.
            String nom = nommer(contexte);
            appareil.setUserLabel(nom + " " + appareil.getSecretData().substring(0, 12));
            long expire = Time.currentTimeMillis() + DUREE.toMillis();
            appareil.setCredentialData(
                    JsonSerialization.writeValueAsString(
                            new Confiance(nom, expire, acces(personne))));
            appareil = personne.credentialManager().createStoredCredential(appareil);
            contexte.getSession()
                    .getContext()
                    .getHttpResponse()
                    .setCookieIfAbsent(
                            new NewCookie.Builder(nomTemoin(personne))
                                    .value(appareil.getId() + "." + secret)
                                    .path("/realms/" + contexte.getRealm().getName() + "/")
                                    .maxAge((int) DUREE.toSeconds())
                                    .secure(true)
                                    .httpOnly(true)
                                    .sameSite(NewCookie.SameSite.STRICT)
                                    .build());
            contexte.getEvent().detail("appareil", "ajoute");
        } catch (Exception e) {
            // Le code était juste : la personne entre, et le code sera redemandé la prochaine fois.
            JOURNAL.error("Appareil de confiance non enregistré", e);
        }
    }

    private static void oublierPerimes(UserModel personne) {
        String acces = acces(personne);
        List<CredentialModel> appareils =
                personne.credentialManager().getStoredCredentialsByTypeStream(TYPE).toList();
        for (CredentialModel a : appareils) {
            boolean valable;
            try {
                Confiance c = JsonSerialization.readValue(a.getCredentialData(), Confiance.class);
                valable = Time.currentTimeMillis() < c.expire() && acces.equals(c.acces());
            } catch (Exception e) {
                valable = false;
            }
            if (!valable) {
                personne.credentialManager().removeStoredCredentialById(a.getId());
            }
        }
    }

    private static boolean aUnCode(UserModel personne) {
        return personne.credentialManager()
                .getStoredCredentialsByTypeStream(OTPCredentialModel.TYPE)
                .findAny()
                .isPresent();
    }

    /** Un même navigateur peut servir à plusieurs comptes : chacun a son témoin. */
    private static String nomTemoin(UserModel personne) {
        return "FORENSICX_APPAREIL_" + personne.getId();
    }

    private static String nommer(AuthenticationFlowContext contexte) {
        DeviceRepresentation d =
                contexte.getSession()
                        .getProvider(DeviceRepresentationProvider.class)
                        .deviceRepresentation();
        String navigateur = d == null || d.getBrowser() == null ? "Navigateur" : d.getBrowser();
        String systeme = d == null || d.getOs() == null ? "" : " sur " + d.getOs();
        return navigateur.replaceFirst("/.*", "") + systeme;
    }

    private static String acces(UserModel personne) {
        return empreinte(
                personne.credentialManager()
                        .getStoredCredentialsStream()
                        .filter(
                                c ->
                                        PasswordCredentialModel.TYPE.equals(c.getType())
                                                || OTPCredentialModel.TYPE.equals(c.getType()))
                        .sorted(Comparator.comparing(CredentialModel::getId))
                        .map(c -> c.getId() + " " + c.getCreatedDate())
                        .collect(Collectors.joining("\n")));
    }

    private static String empreinte(String texte) {
        try {
            return HexFormat.of()
                    .formatHex(MessageDigest.getInstance("SHA-256").digest(octets(texte)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] octets(String texte) {
        return texte.getBytes(StandardCharsets.UTF_8);
    }
}
