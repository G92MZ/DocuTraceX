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
LEVELS = ("clean", "suspicious", "phishing", "malicious")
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
