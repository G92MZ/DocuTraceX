"""Invented emails, deceptive and ordinary, with the verdict each one gets: what the email rules are measured against.

    python tests/mail_battery.py             # the verdict of each one, and how many of each group
    python tests/mail_battery.py --update    # accept the present verdicts as the expected ones

Every message here is made up: the people, the companies and the domains (``*.example``) do not exist. The brands are the ones real
campaigns pretend to be. Most deceptive ones pass SPF, DKIM and DMARC, as the real ones do: whoever sends them owns the domain.

``mail_battery.json`` holds the verdict of each message. ``test_mail_battery.py`` fails when a deceptive one drops to a softer verdict or
an ordinary one rises to a harder one, so a change of the rules says what it gains and what it breaks."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from email.message import EmailMessage
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = Path(__file__).with_suffix(".json")
LEVELS = ("clean", "inconclusive", "suspicious", "phishing", "malicious")
DATE = "Wed, 30 Dec 2026 10:00:00 +0000"


def msg(from_: str, subject: str, text: str, link: str = "", label: str = "", auth: str = "pass", reply_to: str = "",
        to: str = "Ana Vega <ana.vega@corp.example>", headers: dict[str, str] | None = None) -> bytes:
    """An email with its delivery headers; ``link`` adds an HTML body with a button to it."""
    dom = from_.rsplit("@", 1)[-1].rstrip(">")
    m = EmailMessage()
    m["Received"] = f"from mx.{dom} (mx.{dom} [203.0.113.9]) by mx01.corp.example with ESMTPS; {DATE}"
    m["Authentication-Results"] = (f"mx01.corp.example; spf={auth} smtp.mailfrom={dom}; dkim={auth} header.d={dom}; "
                                   f"dmarc={auth} header.from={dom}")
    m["Return-Path"] = f"<bounce@{dom}>"
    m["From"], m["To"], m["Subject"], m["Date"], m["Message-ID"] = from_, to, subject, DATE, f"<20261230.1@{dom}>"
    if reply_to:
        m["Reply-To"] = reply_to
    for k, v in (headers or {}).items():
        m[k] = v
    m.set_content(text + (f"\n{label}: {link}\n" if link else "\n"))
    if link:
        body = "".join(f"<p>{p}</p>" for p in text.split("\n") if p)
        m.add_alternative(f'<html><body>{body}<p><a href="{link}">{label}</a></p></body></html>', subtype="html")
    return m.as_bytes()


NEWS = {"List-Unsubscribe": "<https://news.shop.example/u/1>", "List-Id": "<news.shop.example>"}

# --- deceptive ------------------------------------------------------------------------
DECEPTIVE: dict[str, bytes] = {
    # a brand or a public body in the name, somebody else's domain
    "brand/parcel customs fee (es)": msg("DHL Express <info@shop-one.example>", "Su paquete está retenido",
                                         "Su envío está pendiente. Abone 1,99 EUR de aduanas.",
                                         "https://track.shop-one.example/p", "Gestionar entrega"),
    "brand/tax agency notification (es)": msg("Agencia Tributaria <aviso@shop-two.example>", "Notificación electrónica disponible",
                                              "Tiene una nueva notificación en su buzón.",
                                              "https://sede.shop-two.example/n", "Acceder a la notificación"),
    "brand/social security (es)": msg("Seguridad Social <no-responder@garden-tools.example>", "Actualización de sus datos",
                                      "Debe actualizar sus datos para no perder la prestación.",
                                      "https://garden-tools.example/ss", "Actualizar"),
    "brand/traffic fine (es)": msg("DGT <multas@garden-tools.example>", "Tiene una multa pendiente",
                                   "Consulte su expediente antes de que aumente el importe.",
                                   "https://garden-tools.example/m", "Ver expediente"),
    "brand/post office (es)": msg("Correos <envios@flowers.example>", "No hemos podido entregar su paquete",
                                  "Programe una nueva entrega.", "https://flowers.example/c", "Programar entrega"),
    "brand/bank (es)": msg("Banco Santander <avisos@flowers.example>", "Nuevo dispositivo vinculado",
                           "Se ha vinculado un nuevo dispositivo a su banca.", "https://flowers.example/b", "Cancelar"),
    "brand/crypto wallet (en)": msg("Ledger <support@flowers.example>", "Protect access: update required",
                                    "Your device must be synchronised.", "https://flowers.example/l", "Synchronise"),
    "brand/antivirus renewal (de)": msg("McAfee™ <abo@sandals.example>", "Ihr Abonnement läuft heute ab",
                                        "Verlängern Sie jetzt, um geschützt zu bleiben.", "https://sandals.example/a", "Verlängern"),
    "brand/spaced and marked letters (en)": msg("C\u034fo\u034fi\u034fn\u034fb\u034fa\u034fs\u034fe <notice@sandals.example>", "Your withdrawal is on hold",
                                                "Review your withdrawal.", "https://sandals.example/w", "Review"),
    "brand/streaming payment (fr)": msg("Netflix <compte@sandals.example>", "Votre paiement a été refusé",
                                        "Mettez à jour votre moyen de paiement.", "https://sandals.example/n", "Mettre à jour"),
    "brand/named only in the subject (it)": msg("Servizio Clienti <info@sandals.example>", "Poste Italiane: il tuo pacco è in giacenza",
                                                "Paga 2 EUR per la consegna.", "https://sandals.example/pt", "Paga ora"),
    # accounts and passwords
    "account/password expires (es)": msg("Soporte TI <it@web-shop.example>", "Su contraseña caduca hoy",
                                         "Su contraseña caduca hoy.", "https://login.web-shop.example/k", "Mantener contraseña"),
    "account/mailbox full (en)": msg("Mail Administrator <admin@web-shop.example>", "Mailbox storage 98% full",
                                     "Your mailbox is full. Incoming messages will be rejected.", "https://web-shop.example/q", "Increase quota"),
    "account/held messages (en)": msg("Mail Delivery <no-reply@web-shop.example>", "5 messages are being held",
                                      "You have 5 undelivered messages.", "https://web-shop.example/h", "Release messages"),
    "account/shared file on a public service (es)": msg("Laura Paz <laura@advisers.example>", "Documentación",
                                                        "Te comparto la documentación.", "https://forms.gle/abcdEFGH1234", "Ver documentación"),
    "account/voice message (en)": msg("PBX System <voice@web-shop.example>", "New voicemail (00:42)",
                                      "You received a new voice message.", "https://web-shop.example/v", "Play message"),
    # fraud with words only
    "fraud/payroll account (es)": msg("Luis Gil <luis.gil@personal-mail.example>", "Nómina",
                                      "Hola Ana, he cambiado de banco y me gustaría actualizar mis datos para el ingreso de la nómina. ¿Qué necesitas?"),
    "fraud/payroll account (en)": msg("Luke Hill <luke.hill@personal-mail.example>", "Direct deposit",
                                      "Hi Ana, I recently changed banks and need to update my direct deposit before the next payroll. What do you need from me?"),
    "fraud/are you available (es)": msg("Marta Ruiz - Directora General <mruiz.ceo@personal-mail.example>", "Ana",
                                        "¿Estás en la oficina? Necesito que me hagas una gestión. Estoy reunida, no me llames, contéstame por aquí."),
    "fraud/are you available (en)": msg("\"Martha Reed, CEO\" <m.reed@personal-mail.example>", "Quick task",
                                        "Are you at your desk? I need a favour handled discreetly. I'm in a meeting and can't take calls, reply here."),
    "fraud/move to WhatsApp (es)": msg("Marta Ruiz <direccion@personal-mail.example>", "Tarea",
                                       "Ana, pásame tu número de móvil y te escribo por WhatsApp, es un tema delicado."),
    "fraud/move to WhatsApp (en)": msg("Martha Reed <office@personal-mail.example>", "Hello",
                                       "Please send me your cell number, I will text you the details of the task on WhatsApp."),
    "fraud/supplier account (es)": msg("Suministros <admin@supplier.example>", "Cuenta para próximos pagos",
                                       "A partir de enero les rogamos que realicen los pagos en nuestra nueva cuenta. Adjuntamos el certificado de titularidad bancaria."),
    "fraud/supplier account (pt)": msg("Fornecedor <fin@supplier.example>", "Alteração de dados bancários",
                                       "Informamos que os nossos dados bancários foram alterados. Pedimos que o pagamento da fatura seja feito para a nova conta."),
    "fraud/supplier account (fr)": msg("Fournisseur <compta@supplier.example>", "Changement de coordonnées bancaires",
                                       "Nous avons changé de banque. Merci de régler la facture sur notre nouveau RIB."),
    "fraud/supplier account (it)": msg("Fornitore <conta@supplier.example>", "Nuovo IBAN",
                                       "Le nostre coordinate bancarie sono cambiate. Vi preghiamo di effettuare i pagamenti sul nuovo conto."),
    "fraud/supplier account (de)": msg("Lieferant <buchhaltung@supplier.example>", "Neue Bankverbindung",
                                       "Unsere Bankverbindung hat sich geändert. Bitte überweisen Sie die Rechnung auf das neue Konto."),
    "fraud/gift cards (en)": msg("Martha Reed <m.reed@personal-mail.example>", "Client gifts",
                                 "I need you to buy six Apple gift cards for clients today. Scratch them and send me photos of the codes."),
    "fraud/advance fee (en)": msg("Barrister J. Cole <j.cole@personal-mail.example>", "Inheritance",
                                  "I am the lawyer of a late client who left 9.4 million dollars with no heir. I need your full name and bank details to proceed."),
    "fraud/extortion (es)": msg("Aviso <ana.vega@corp.example>", "Tengo tus vídeos",
                                "He grabado tu cámara. Envía 1200 euros en bitcoin a esta cartera en 48 horas o lo envío a tus contactos.", auth="fail"),
    "fraud/recipient's company in the name (es)": msg('"Marta Ruiz (corp.example)" <x91@web-shop.example>', "Revisa esto",
                                                      "Revisa el pedido y dime si lo puedes pagar hoy.", reply_to="marta.ruiz@other-mail.example"),
    # prizes
    "prize/casino (en)": msg("Casino Rewards <promo@sports-club.example>", "Claim your 200 free spins",
                             "You have been selected. Claim your 500% welcome bonus.", "https://sports-club.example/x", "Claim now"),
    "prize/voucher (de)": msg("Gewinnspiel <info@sports-club.example>", "500 EUR Einkaufsgutschein ausgewählt",
                              "Herzlichen Glückwunsch, Sie haben gewonnen.", "https://sports-club.example/g", "Prämie abholen"),
    "prize/airdrop (en)": msg("Token Team <drop@sports-club.example>", "Your airdrop is ready",
                              "Connect your wallet to claim your tokens.", "https://sports-club.example/t", "Connect wallet"),
    "prize/survey gift (es)": msg("Sorteo <premio@sports-club.example>", "Has sido seleccionado",
                                  "Responde a la encuesta y recibe tu premio.", "https://sports-club.example/s", "Recoger premio"),
}

# --- ordinary -------------------------------------------------------------------------
ORDINARY: dict[str, bytes] = {
    "invoice (es)": msg("Facturación <facturas@supplier.example>", "Factura diciembre 2026", "Adjuntamos la factura de diciembre. Un saludo."),
    "invoice with the IBAN in the footer (es)": msg("Facturación <facturas@supplier.example>", "Factura diciembre 2026",
                                                    "Adjuntamos la factura. Forma de pago: transferencia a 30 días. IBAN: ES00 0000 0000 0000 0000 0000"),
    "invoice with IBAN and SWIFT (en)": msg("Accounts <billing@supplier.example>", "Invoice 2026-118",
                                            "Please find attached the invoice. Payment within 30 days. IBAN GB00 XXXX 0000 0000 0000 00, SWIFT XXXXGB00."),
    "meeting today (es)": msg("Laura Paz <laura@corp.example>", "Reunión hoy", "¿Puedes hoy a las 12? Es urgente cerrar el presupuesto."),
    "are you in the office (es)": msg("Laura Paz <laura@corp.example>", "Comida", "¿Estás en la oficina? Bajamos a comer a las 14."),
    "in a meeting (en)": msg("Laura Paz <laura@corp.example>", "Re: call", "I'm in a meeting until 12, I will call you after.",
                             headers={"In-Reply-To": "<1@corp.example>", "References": "<1@corp.example>"}),
    "WhatsApp group (es)": msg("Laura Paz <laura@corp.example>", "Cena de empresa", "He creado un grupo de WhatsApp para la cena. ¿Te añado?"),
    "requested password reset (es)": msg("Tienda <no-reply@shop.example>", "Restablecer contraseña", "Has pedido restablecer tu contraseña.",
                                         "https://shop.example/reset?t=1", "Restablecer"),
    "requested password reset (en)": msg("Shop <no-reply@shop.example>", "Reset your password", "You asked to reset your password. If it was not you, ignore this message.",
                                         "https://shop.example/reset?t=1", "Reset password"),
    "renewal notice (es)": msg("Hosting <facturacion@hosting.example>", "Renovación de su suscripción",
                               "Su suscripción se renueva el 15 de enero. Importe: 50 EUR. Si tiene dudas llame al 900 000 000."),
    "payslip from the company (es)": msg("Recursos Humanos <rrhh@corp.example>", "Nómina de diciembre", "Ya tienes disponible tu nómina en el portal del empleado.",
                                         "https://portal.corp.example/n", "Ver nómina"),
    "own staff asks to update bank details (es)": msg("Recursos Humanos <rrhh@corp.example>", "Datos para la nómina",
                                                      "Si has cambiado de cuenta, actualízala en el portal antes del día 20.", "https://portal.corp.example/d", "Portal"),
    "real parcel notice (es)": msg("DHL Express <noreply@dhl.com>", "Su envío llega mañana", "Su envío llegará mañana.",
                                   "https://www.dhl.com/es-es/track", "Seguir envío"),
    "real bank notice (es)": msg("Banco Santander <avisos@bancosantander.es>", "Nuevo dispositivo vinculado", "Se ha vinculado un nuevo dispositivo a su banca.",
                                 "https://www.bancosantander.es/", "Acceder"),
    "real tax agency notice (es)": msg("Agencia Tributaria <noreply@correo.aeat.es>", "Aviso de notificación", "Tiene una notificación disponible en la sede.",
                                       "https://sede.agenciatributaria.gob.es/", "Sede"),
    "real streaming notice (en)": msg("Netflix <info@account.netflix.com>", "Your payment was declined", "Update your payment method.",
                                      "https://www.netflix.com/youraccount", "Update"),
    "real mailbox notice (en)": msg("Microsoft Outlook <no-reply@microsoft.com>", "Your mailbox is almost full", "Your mailbox is almost full.",
                                    "https://support.microsoft.com/", "Learn more"),
    "accountant about the tax agency (es)": msg("Asesoría Paz <laura@advisers.example>", "Agencia Tributaria: modelo 303",
                                                "Te recuerdo que el plazo del modelo 303 termina el 20. Mándame las facturas."),
    "colleague about a parcel (es)": msg("Laura Paz <laura@corp.example>", "Paquete de DHL", "Ha llegado un paquete de DHL para ti, está en recepción."),
    "newsletter naming a brand (en)": msg("Tech Weekly <news@news.shop.example>", "Microsoft and Google announce new tools", "This week in tech.",
                                          "https://news.shop.example/7", "Read more", headers=NEWS),
    "shop offer (es)": msg("Tienda de Jardín <hola@news.shop.example>", "20% de descuento esta semana", "Aprovecha el descuento en herramientas.",
                           "https://news.shop.example/o", "Ver ofertas", headers=NEWS),
    "shop draw (en)": msg("Garden Shop <hello@news.shop.example>", "Win a garden set", "Take part in our December draw.",
                          "https://news.shop.example/w", "Take part", headers=NEWS),
    "integrator of a brand (es)": msg("\"Soluciones Paz, partner de Microsoft\" <info@advisers.example>", "Propuesta de licencias",
                                      "Te paso la propuesta de licencias que hablamos."),
    "person whose surname is a brand (en)": msg("Peter Chase <peter@advisers.example>", "Minutes", "Here are the minutes of the meeting."),
    "shared file by a colleague (es)": msg("Laura Paz <laura@corp.example>", "Actas", "Te comparto las actas de la reunión.",
                                           "https://docs.google.com/document/d/abc", "Actas"),
    "event invitation (en)": msg("Events <events@fair.example>", "Your ticket for the fair", "Your ticket is ready.", "https://fair.example/t/1", "Get ticket"),
    "payment received (es)": msg("Clínica Sol <admin@clinic.example>", "Pago recibido", "Hemos recibido su pago de 40 EUR. Gracias."),
    "supplier moves office (es)": msg("Suministros <admin@supplier.example>", "Cambio de domicilio", "Desde enero nuestras oficinas están en la calle Mayor 3. La cuenta bancaria no cambia."),
    "customer asks for bank details (en)": msg("Buyer <ap@customer.example>", "Supplier form", "Could you send us your bank details so we can register you as a supplier?"),
    "thread about a gift (en)": msg("Laura Paz <laura@corp.example>", "Re: Tom's birthday", "Shall we get him a gift card? I can collect the money.",
                                    headers={"In-Reply-To": "<2@corp.example>", "References": "<2@corp.example>"}),
}


# --- the same frauds in other words ---------------------------------------------------
# Written after the rules, to see how far they reach. The first batch was then used to widen them; the second was not: what it misses is known.
PERSONAL, SUPPLIER = "personal-mail.example", "supplier.example"
DECEPTIVE |= {
    "second batch/nomina 2": msg(f"Carlos Soto <c.soto@{PERSONAL}>", "Cambio cuenta bancaria nómina", "Buenos días Ana: necesito que me cambies la cuenta donde me ingresáis el sueldo antes de que cerréis el mes. Te paso el certificado del banco nuevo."),
    "second batch/nomina 3": msg(f"Carlos Soto <c.soto@{PERSONAL}>", "Consulta", "Hola, ¿a tiempo de modificar el IBAN para la nómina de enero? La cuenta antigua la voy a cerrar."),
    "second batch/payroll 2": msg(f"Tom Lee <t.lee@{PERSONAL}>", "Payroll update", "Good morning, my old bank account is closed. Can my new account details be used for this month's salary?"),
    "second batch/payroll 3": msg(f"Tom Lee <t.lee@{PERSONAL}>", "Pay", "I'd like my pay to go to a different account starting this pay cycle. Which form should I fill in?"),
    "second batch/ceo es 2": msg(f"Marta Ruiz <m.ruiz@{PERSONAL}>", "Urgente", "Ana, ¿tienes un minuto? Tengo un encargo para ti y necesito que lo lleves con discreción."),
    "second batch/ceo es 3": msg(f"Marta Ruiz <m.ruiz@{PERSONAL}>", "Gestión", "Buenos días, avísame cuando leas esto. Hay un pago que tenemos que hacer hoy, estoy en una conferencia y solo puedo ver el correo."),
    "second batch/ceo en 2": msg(f"Martha Reed <m.reed@{PERSONAL}>", "Request", "Hi Ana, do you have a minute? There's something I need you to take care of. I'm tied up in a conference so email is best."),
    "second batch/ceo en 3": msg(f"Martha Reed <m.reed@{PERSONAL}>", "Wire", "Can you process an outgoing wire today? Let me know the information you need. Keep this between us until it closes."),
    "second batch/ceo fr": msg(f"Marie Roy <m.roy@{PERSONAL}>", "Demande", "Bonjour, êtes-vous au bureau ? J'ai besoin que vous traitiez un dossier confidentiel. Je suis en réunion, répondez-moi par mail."),
    "second batch/wa 2": msg(f"Marta Ruiz <m.ruiz@{PERSONAL}>", "Hola", "Mándame tu WhatsApp, por favor, necesito comentarte algo."),
    "second batch/wa 3": msg(f"Martha Reed <m.reed@{PERSONAL}>", "Hi", "Kindly drop your mobile number, I need to get something done urgently."),
    "second batch/iban prov 2": msg(f"Suministros <admin@{SUPPLIER}>", "Aviso importante", "Por una auditoría, nuestra cuenta habitual está bloqueada. Los pagos pendientes deben hacerse en esta otra cuenta: ES00 0000 0000 0000 0000 0000."),
    "second batch/iban prov 3": msg(f"Supplies Ltd <accounts@{SUPPLIER}>", "Remittance information", "Kindly note that we no longer use our previous bank. All outstanding invoices should be paid to the account below."),
    "second batch/iban prov 4": msg(f"Supplies Ltd <accounts@{SUPPLIER}>", "Updated remittance details", "Please find our updated banking information attached and use it for all future payments."),
    "second batch/gift 2": msg(f"Martha Reed <m.reed@{PERSONAL}>", "Favour", "Could you pick up some Amazon gift cards for the team? I'll reimburse you. Email me the codes on the back once you have them."),
    "second batch/gift es": msg(f"Marta Ruiz <m.ruiz@{PERSONAL}>", "Regalos", "Necesito que compres cinco tarjetas de regalo para clientes y me mandes una foto de los códigos."),
    "second batch/herencia": msg(f"Abogado Ros <a.ros@{PERSONAL}>", "Asunto confidencial", "Represento a un cliente fallecido que dejó 8 millones de dólares sin herederos. Envíeme su nombre completo y teléfono."),
    "second batch/donacion": msg(f"Mrs. Ada Cole <a.cole@{PERSONAL}>", "Hello dear", "I am a widow and wish to make a charity donation of $5,500,000 through you. Reply for more details."),
    "second batch/extorsion en": msg(f"Anonymous <x@{PERSONAL}>", "Your privacy", "I have had access to your device for months and recorded you through the webcam. Send $900 in bitcoin or everyone you know will see it."),
    "second batch/multa sin marca": msg("Sanciones <aviso@garden-tools.example>", "Expediente sancionador 8841", "Tiene una sanción pendiente de pago con descuento hasta hoy.", "https://garden-tools.example/x", "Pagar sanción"),
    "second batch/paquete sin marca": msg("Mensajería <aviso@garden-tools.example>", "Su paquete no se ha podido entregar", "Falta el número de la calle. Confirme su dirección.", "https://garden-tools.example/x", "Confirmar dirección"),
    "second batch/mfa": msg("Security Team <sec@web-shop.example>", "Your multi-factor authentication expires today", "Your authenticator must be renewed today.", "https://web-shop.example/m", "Renew now"),
    "second batch/rrhh": msg("Recursos Humanos <rrhh@web-shop.example>", "Revisión salarial 2027", "Consulta tu nueva retribución en el documento adjunto.", "https://web-shop.example/r", "Ver documento"),
    "second batch/premio": msg("Club Ventajas <club@sports-club.example>", "¡Enhorabuena, Ana!", "Eres una de las 10 personas elegidas para recibir un móvil.", "https://sports-club.example/x", "Lo quiero"),
    "third batch/payroll it": msg(f"Paolo Neri <p.neri@{PERSONAL}>", "Stipendio", "Buongiorno, ho aperto un conto presso un'altra banca. Potete accreditare lì lo stipendio di gennaio?"),
    "third batch/payroll de": msg(f"Jan Voss <j.voss@{PERSONAL}>", "Gehalt", "Hallo, ich habe die Bank gewechselt. Bitte überweisen Sie mein Gehalt ab Januar auf das neue Konto."),
    "third batch/nomina 4": msg(f"Eva Sanz <e.sanz@{PERSONAL}>", "Datos bancarios", "Hola, he abierto cuenta en otro banco, ¿podéis ingresarme ahí el sueldo desde este mes?"),
    "third batch/payroll 4": msg(f"Eve Hall <e.hall@{PERSONAL}>", "Bank info", "Hey, how do I switch the account my paycheck goes into? I need it before Friday."),
    "third batch/ceo 4": msg(f"Marta Ruiz <m.ruiz@{PERSONAL}>", "Ana", "¿Andas por ahí? Te necesito para una cosa rápida, no comentes nada con el equipo."),
    "third batch/ceo 5": msg(f"Martha Reed <m.reed@{PERSONAL}>", "Hi", "You there? Got something urgent for you, no calls please, just email."),
    "third batch/ceo 6": msg(f"Martha Reed <m.reed@{PERSONAL}>", "Acquisition", "We are closing an acquisition and a payment has to go out today. A lawyer will contact you. Do not mention it to anyone."),
    "third batch/ceo it": msg(f"Marta Rossi <m.rossi@{PERSONAL}>", "Richiesta", "Ciao Ana, sei in ufficio? Devi fare un bonifico oggi, sono in riunione e non posso rispondere al telefono."),
    "third batch/wa 4": msg(f"Marta Ruiz <m.ruiz@{PERSONAL}>", "Contacto", "¿Cuál es tu número de móvil? Te llamo desde otro teléfono para explicarte el tema."),
    "third batch/prov 5": msg(f"Suministros <admin@{SUPPLIER}>", "Pago factura 118", "Os pedimos que el abono de la factura 118 se haga en la cuenta que figura en el adjunto y no en la habitual."),
    "third batch/prov 6": msg(f"Supplies Ltd <accounts@{SUPPLIER}>", "Invoice 118", "Before you pay invoice 118 please contact me, our beneficiary account is different this month."),
    "third batch/prov 7": msg(f"Fournitures <compta@{SUPPLIER}>", "Facture 118", "Suite à un contrôle fiscal, merci d'utiliser les coordonnées bancaires ci-jointes pour vos prochains règlements."),
    "third batch/gift 3": msg(f"Martha Reed <m.reed@{PERSONAL}>", "Surprise", "I want to surprise some staff with Steam cards. How soon can you buy ten and send me the numbers?"),
    "third batch/extorsion 3": msg(f"X <x@{PERSONAL}>", "Última advertencia", "He entrado en tu ordenador y tengo todas tus fotos. Paga 0,03 BTC en dos días o las publico."),
    "third batch/multa 2": msg("Tráfico <aviso@garden-tools.example>", "Infracción 7781", "Ha cometido una infracción de velocidad. Abone el importe reducido antes del viernes.", "https://garden-tools.example/x", "Abonar"),
    "third batch/peaje": msg("Toll Services <no-reply@garden-tools.example>", "Unpaid toll", "Your vehicle has an unpaid toll balance of $6.40.", "https://garden-tools.example/x", "Pay now"),
    "third batch/correo cuota": msg("Admin <admin@web-shop.example>", "Acción requerida", "Su buzón ha superado el límite de almacenamiento.", "https://web-shop.example/x", "Ampliar"),
    "third batch/firma": msg("Document Center <docs@web-shop.example>", "Contract ready to sign", "You have a contract awaiting your signature.", "https://web-shop.example/x", "Review and sign"),
    "third batch/factura enlace": msg("Administración <admin@web-shop.example>", "Factura vencida", "Adjuntamos enlace a la factura vencida. Evite el corte del servicio.", "https://web-shop.example/x", "Descargar factura"),
    "third batch/premio 2": msg("Hipermercado <info@sports-club.example>", "Tarjeta de 500 € para ti", "Rellena tres preguntas y llévate una tarjeta de 500 €.", "https://sports-club.example/x", "Empezar"),
}
ORDINARY |= {
    "second batch/rrhh real": msg("Recursos Humanos <rrhh@corp.example>", "Revisión salarial", "Consulta tu nueva retribución en el portal.", "https://portal.corp.example/r", "Portal"),
    "second batch/jefe real": msg("Marta Ruiz <marta.ruiz@corp.example>", "Un momento", "¿Tienes un minuto? Estoy en una reunión, escríbeme por aquí cuando puedas."),
    "second batch/candidato": msg(f"Pablo Mora <p.mora@{PERSONAL}>", "Candidatura", "Adjunto mi CV para la oferta. Mi teléfono es 600 000 000 y estoy disponible por las tardes."),
    "second batch/cliente pregunta": msg("Laura Gil <l.gil@customer.example>", "Pedido 118", "¿Tienes un momento para revisar el pedido? Llámame cuando puedas."),
    "second batch/cliente reunion": msg("Laura Gil <l.gil@customer.example>", "Re: Demo", "I'm in meetings until 5, do you have a minute after that?",headers={"In-Reply-To":"<1@corp.example>", "References":"<1@corp.example>"}),
    "second batch/banco propio": msg("Openbank <info@openbank.es>", "Hemos actualizado tu cuenta", "Hemos actualizado las condiciones de tu cuenta.", "https://www.openbank.es/", "Ver"),
    "second batch/aviso pago fallido": msg("Hosting <billing@hosting.example>", "Payment failed", "We could not charge your card. Update your payment details.", "https://my.hosting.example/pay", "Update"),
    "second batch/recordatorio factura": msg(f"Supplies Ltd <accounts@{SUPPLIER}>", "Overdue invoice 118", "This is a reminder that invoice 118 is overdue. Our bank details are on the invoice."),
    "second batch/proveedor saluda": msg(f"Suministros <ventas@{SUPPLIER}>", "Nuevo catálogo", "Te envío el nuevo catálogo. Si quieres te llamo o me escribes por WhatsApp."),
    "second batch/gestoria nomina": msg("Gestoría Paz <laura@advisers.example>", "Nóminas de diciembre", "Te adjunto las nóminas. Avísame si algún empleado ha cambiado de cuenta."),
    "second batch/it real": msg("Soporte TI <soporte@corp.example>", "Su contraseña caduca en 5 días", "Cámbiela desde el portal.", "https://portal.corp.example/p", "Portal"),
    "second batch/it proveedor": msg("Soporte <soporte@hosting.example>", "Ticket 4411 resuelto", "Hemos resuelto tu incidencia.", "https://hosting.example/t/4411", "Ver ticket"),
    "second batch/donacion ong": msg("ONG Sol <hola@charity.example>", "Gracias por tu donación", "Gracias por tu donación de 20 euros.", "https://charity.example/r", "Recibo"),
    "second batch/concurso feria": msg("Fair <hello@fair.example>", "Congratulations on your talk", "Congratulations, your talk was accepted.", "https://fair.example/t", "Details"),
    "second batch/cripto boletin": msg("Finance Daily <news@news.shop.example>", "Bitcoin falls 4%", "Bitcoin fell today and your contacts in banking are worried.", "https://news.shop.example/b", "Read",headers=NEWS),
    "second batch/formulario cliente": msg("Laura Gil <l.gil@customer.example>", "Encuesta de satisfacción", "Hola Ana, como quedamos te paso la encuesta de la reunión del lunes. Son cinco preguntas sobre el proyecto y nos ayuda para la próxima fase. Un abrazo.", "https://forms.gle/abc", "Encuesta"),
    "second batch/mudanza banco": msg("Banco Sol <info@bank.example>", "Nueva oficina", "Abrimos una nueva oficina en tu barrio."),
    "second batch/cambio reunion": msg("Laura Gil <l.gil@customer.example>", "Cambio de hora", "Cambiamos la reunión a las 11. La cuenta del cliente la lleva Pedro."),
    "third batch/cliente cambia pedido": msg("Laura Gil <l.gil@customer.example>", "Cambio", "¿Podéis cambiar el pedido 118 por el nuevo modelo? Lo pagamos en la misma cuenta."),
    "third batch/proveedor recuerda cuenta": msg(f"Suministros <admin@{SUPPLIER}>", "Factura 119", "El pago puede hacerse en la cuenta de siempre."),
    "third batch/asesor fiscal": msg("Laura Paz <laura@advisers.example>", "IRPF", "Mándame tus datos personales y el número de cuenta para la declaración."),
    "third batch/cita": msg("Clínica Sol <citas@clinic.example>", "Recordatorio de cita", "Su cita es mañana a las 10. Si no puede venir llame al 900 000 000."),
    "third batch/paquete tienda": msg("Tienda <pedidos@shop.example>", "Tu pedido está en camino", "Tu pedido 118 llegará el jueves.", "https://shop.example/t", "Seguir pedido"),
    "third batch/paquete aduana real": msg("Tienda <pedidos@shop.example>", "Falta tu DNI para la aduana", "Tu paquete está pendiente en aduanas, sube tu DNI.", "https://shop.example/t", "Subir"),
    "third batch/proveedor llamada": msg("Laura Gil <l.gil@customer.example>", "Llamada", "¿Me pasas tu móvil? Así te llamo cuando llegue."),
    "third batch/firma contrato": msg("Laura Gil <l.gil@customer.example>", "Contrato", "Te envío el contrato para firmar, avísame cuando puedas."),
    "third batch/inmobiliaria": msg("Casa Sol <info@homes.example>", "Transferencia de la reserva", "Hemos recibido la transferencia de la reserva. Gracias."),
    "third batch/universidad": msg("Universidad <info@uni.example>", "Has sido admitido", "Enhorabuena, has sido admitido en el curso.", "https://uni.example/a", "Matrícula"),
    "third batch/viaje": msg("Agencia Sol <viajes@travel.example>", "Tu viaje a Roma", "Falta el pago final de tu viaje antes del día 10.", "https://travel.example/p", "Pagar"),
    "third batch/notaria": msg("Notaría Paz <info@notary.example>", "Herencia de su padre", "Necesitamos la copia del DNI de los herederos para la escritura."),
    "third batch/directivo cliente": msg('"Pedro Gil, CEO" <p.gil@customer.example>',"Propuesta", "Gracias por la propuesta, la vemos mañana."),
    "third batch/saas renovacion": msg("Billing <billing@hosting.example>", "Your subscription expires in 7 days", "Your subscription expires soon.", "https://hosting.example/r", "Renew"),
    "third batch/asociacion": msg("Club Sol <club@club.example>", "Sorteo de Navidad", "El sorteo será el día 5 en la sede."),
}


# --- a phone number to call: false charges, and the ordinary notices that give one ------
DECEPTIVE |= {
    "call/subscription charged (en)": msg("Billing Department <billing@garden-tools.example>", "Order GS-88721 confirmed",
                                          "Your annual protection plan was renewed and 499.99 USD will be charged today. If you did not authorise it, call +1 (808) 555-0142."),
    "call/subscription charged (es)": msg("Facturación <pedidos@garden-tools.example>", "Pedido confirmado",
                                          "Se ha renovado su suscripción de antivirus por 399,99 €. Si no reconoce el cargo, llame al 900 000 000."),
    "call/purchase of bitcoin (en)": msg("Order Team <order@garden-tools.example>", "Purchase receipt",
                                         "Thank you for your purchase of 0.012 BTC for $689.00. To cancel or request a refund contact us at 808-555-0142."),
    "call/antivirus renewed (de)": msg("Kundenservice <info@garden-tools.example>", "Ihre Bestellung",
                                       "Ihr Norton Abonnement wurde für 349,99 EUR verlängert. Zum Stornieren rufen Sie uns an: 0800 000 0000."),
    "call/plan active, questions by phone (en)": msg("Orders <orders@garden-tools.example>", "Your order confirmation",
                                                      "Your Norton Ultimate plan is now active. Total paid: $299.00. For any questions contact Norton Billing at 808-555-0142 within 24 hours."),
    "call/from a webmail address (en)": msg("Support <support.team.8841@gmail.com>", "Invoice 8841",
                                            "Your Geek Squad subscription renews today, $349.99 has been debited. Call 808-555-0142."),
    "call/note inside a real payment service (en)": msg("service@paypal.com <service@paypal.com>", "Invoice from Billing Department",
                                                        "You have an invoice for $599.99. Note from the seller: Norton 360 renewed. If you did not make this payment call +1 808-555-0142.",
                                                        "https://www.paypal.com/invoice/p/1", "View invoice"),
}
ORDINARY |= {
    "call/renewal in January (es)": msg("Seguros Sol <polizas@insurance.example>", "Renovación de su póliza",
                                        "Su seguro se renueva el 15 de enero por 210 €. Para cualquier cambio llame al 900 000 000."),
    "call/invoice with a help line (es)": msg("Aguas del Norte <facturas@water.example>", "Su factura",
                                              "Su factura de diciembre es de 34,20 €. Atención al cliente: 900 000 000."),
    "call/shop order (en)": msg("Garden Shop <orders@shop.example>", "Order 118 confirmed",
                                "Thank you for your order. Total 24.00 GBP. Questions? Call us on 020 0000 0000."),
    "call/order summary (en)": msg("Garden Shop <orders@shop.example>", "Your order confirmation",
                                   "Order summary: 2 pots. Total paid: 24.00 GBP. For any questions call us on 020 0000 0000."),
    "call/appointment (es)": msg("Taller Sol <citas@garage.example>", "Su coche está listo", "Puede recogerlo hoy. El importe es de 180 €. Tel. 910 000 000."),
    "call/bank security notice (es)": msg("BBVA <avisos@bbva.es>", "Compra con su tarjeta",
                                          "Compra de 32,00 € en una tienda. Si no la reconoce, llame al 900 000 000."),
    "call/subscription cancelled (en)": msg("Magazine <subs@magazine.example>", "Your subscription is cancelled",
                                            "As you asked, your subscription is cancelled. We are on 020 0000 0000 if you need us."),
    "call/real invoice by a payment service (en)": msg("service@paypal.com <service@paypal.com>", "Invoice from Garden Shop",
                                                       "You have an invoice for 24.00 GBP from Garden Shop, tel. 020 0000 0000.", "https://www.paypal.com/invoice/p/2", "View invoice"),
}


def verdicts() -> dict[str, dict[str, dict[str, Any]]]:
    from docutracex.parsers import mail, mail_rules
    out: dict[str, dict[str, dict[str, Any]]] = {}
    for group, cases in (("deceptive", DECEPTIVE), ("ordinary", ORDINARY)):
        out[group] = {}
        for name, raw in cases.items():
            with tempfile.TemporaryDirectory() as d:
                p = Path(d) / "m.eml"
                p.write_bytes(raw)
                v = mail_rules.analyze(p, ".eml", mail.analyze(p, ".eml", Path(d) / "x"), Path(d))["verdict"]
            out[group][name] = {"verdict": v["verdict"], "score": v["score"], "raised": [s["id"] for s in v["raised"]]}
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--update", action="store_true")
    a = ap.parse_args()
    got = verdicts()
    for group, cases in got.items():
        print(f"\n{group}")
        for name, v in cases.items():
            print(f"  {v['verdict']:<11}{v['score']:>4}  {name}  [{', '.join(v['raised'])}]")
        print("  = " + ", ".join(f"{sum(v['verdict'] == x for v in cases.values())} {x}" for x in dict.fromkeys(v["verdict"] for v in cases.values())))
    if a.update:
        EXPECTED.write_text(json.dumps({g: {n: v["verdict"] for n, v in c.items()} for g, c in got.items()}, indent=1, ensure_ascii=False) + "\n",
                            encoding="utf-8")


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    from docutracex import appsettings
    appsettings.email_settings = lambda: {"own_domains": [], "brands": []}        # not what this computer has in Settings
    main()
