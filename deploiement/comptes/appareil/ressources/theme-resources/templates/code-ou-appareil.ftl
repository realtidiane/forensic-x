<#-- La page du code de Keycloak (login-otp.ftl), avec une case en plus. Mêmes identifiants. -->
<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<@layout.registrationLayout displayMessage=!messagesPerField.existsError('totp'); section>
    <#if section="header">
        ${msg("doLogIn")}
    <#elseif section="form">
        <form id="kc-otp-login-form" class="${properties.kcFormClass!}" onsubmit="login.disabled = true; return true;" action="${url.loginAction}" method="post">
            <@field.input name="otp" label=msg("loginOtpOneTime") autocomplete="one-time-code" fieldName="totp" autofocus=true />
            <#if confiancePermise>
                <div class="${properties.kcFormGroupClass!}">
                    <@field.checkbox name="confiance" label=msg("confianceAppareil") value=confianceCochee />
                    <div class="${properties.kcInputHelperTextClass!}">
                        <div class="${properties.kcInputHelperTextItemClass!}">
                            <span class="${properties.kcInputHelperTextItemTextClass!}">${msg("confianceAppareilAide")}</span>
                        </div>
                    </div>
                </div>
            </#if>
            <@buttons.loginButton />
        </form>
    </#if>
</@layout.registrationLayout>
