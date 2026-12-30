"""Who a sender says it is, against the domain it writes from.

Two lists of companies and public bodies with their own domains:

* **built in** — the ones campaigns pretend to be most often, with the names people know them by (*Hacienda*, *DGT*, *Poste Italiane*);
* **downloaded** — 2FA Directory by 2factorauth (MIT), some 2,500 services with their domains, kept up to date with the other email lists
  (:mod:`mailintel`). It is used in *strict* mode only.

*Strict*: the sender's name must be the brand and nothing else but words such as "support" or "notifications". "Chase" and "Chase Support"
name the bank; "Peter Chase" is a person. *Loose* names (``Agencia Tributaria``, ``PayPal``) say who they are inside a longer text."""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Any

# (names, domains). Names in lower case without accents; one that starts with "=" is strict.
BUILTIN: tuple[tuple[str, str], ...] = (
    # Spain: public bodies
    ("agencia tributaria|agenciatributaria|aeat|=hacienda", "agenciatributaria.gob.es aeat.es agenciatributaria.es hacienda.gob.es"),
    ("seguridad social|=tgss|=inss", "seg-social.es seg-social.gob.es"),
    ("direccion general de trafico|=dgt", "dgt.es dgt.gob.es"),
    ("=sepe|servicio publico de empleo", "sepe.es sepe.gob.es"),
    ("=correos|correos express", "correos.es correos.com correosexpress.com correos.post"),
    ("policia nacional|guardia civil", "policia.es guardiacivil.es interior.es"),
    ("mi carpeta ciudadana|=dehu|direccion electronica habilitada", "administracion.gob.es redsara.es"),
    # Spain: banks, energy, telephone
    ("banco santander|=santander", "santander.com bancosantander.es gruposantander.es gruposantander.com santander.co.uk santander.pl openbank.es"),
    ("=bbva", "bbva.com bbva.es bbva.mx"),
    ("caixabank|la caixa|=caixa", "caixabank.com caixabank.es lacaixa.es caixa.gov.br"),
    ("banco sabadell|=sabadell", "bancsabadell.com bancosabadell.com sabadell.com"),
    ("=bankinter", "bankinter.com bankinter.es"),
    ("=unicaja|unicaja banco", "unicajabanco.es unicaja.es"),
    ("=abanca|=ibercaja|=kutxabank|=cajamar|=openbank|=evo banco", "abanca.com ibercaja.es kutxabank.es cajamar.es grupocooperativocajamar.es openbank.es evobanco.com"),
    ("=endesa|=iberdrola|=naturgy|=repsol", "endesa.com endesaclientes.com iberdrola.es iberdrola.com naturgy.com naturgy.es repsol.com repsol.es"),
    ("=movistar|=vodafone|=orange|=masmovil|=yoigo", "movistar.es telefonica.com telefonica.es vodafone.es vodafone.com vodafone.de vodafone.it orange.es orange.fr "
                                                      "orange.com masmovil.es yoigo.com"),
    # couriers and post offices
    ("dhl|dhl express|dhl paket", "dhl.com dhl.de dhl.es"),
    ("=ups|united parcel service", "ups.com upsemail.com"),
    ("fedex", "fedex.com"),
    ("=seur|=mrw|=nacex|=gls|=dpd|=tnt|=evri|=hermes", "seur.com seur.net mrw.es nacex.es nacex.com gls-group.com gls-group.eu gls-spain.es gls-spain.com dpd.com dpd.co.uk "
                                                     "dpd.de dpdgroup.com tnt.com evri.com myhermes.de hermesworld.com"),
    ("poste italiane|=postepay|=bancoposta", "poste.it posteitaliane.it postepay.it"),
    ("la poste|=colissimo|=chronopost", "laposte.fr laposte.net colissimo.fr chronopost.fr laposte.info"),
    ("royal mail|=usps|us postal service|deutsche post|=postnl|=bpost|=correios|canada post|australia post|swiss post|die post",
     "royalmail.com usps.com deutschepost.de post.de postnl.nl bpost.be correios.com.br canadapost.ca auspost.com.au post.ch"),
    # tax and state, other countries
    ("internal revenue service|=irs|=hmrc|hm revenue|impots gouv|=impots|assurance maladie|=ameli|agenzia delle entrate|=inps|receita federal|"
     "autoridade tributaria|=elster|=finanzamt|=gov uk|=belastingdienst|=digid",
     "irs.gov hmrc.gov.uk gov.uk impots.gouv.fr dgfip.finances.gouv.fr ameli.fr assurance-maladie.fr agenziaentrate.gov.it agenziaentrate.it inps.it receita.fazenda.gov.br "
     "gov.br at.gov.pt portaldasfinancas.gov.pt elster.de bund.de belastingdienst.nl digid.nl"),
    # banks and payments, other countries
    ("paypal", "paypal.com paypal.de paypal.es paypal.co.uk"),
    ("american express|=amex|mastercard|=visa|western union|moneygram|=klarna|=stripe|=revolut|=wise|=n26|=bizum",
     "americanexpress.com aexp.com mastercard.com visa.com westernunion.com moneygram.com klarna.com klarna.de stripe.com revolut.com wise.com n26.com bizum.es"),
    ("bank of america|wells fargo|=chase|=citibank|=citi|=barclays|=hsbc|=lloyds bank|=natwest|=halifax",
     "bankofamerica.com bofa.com wellsfargo.com chase.com jpmorgan.com citi.com citibank.com barclays.co.uk barclays.com hsbc.com hsbc.co.uk lloydsbank.co.uk "
     "lloydsbank.com natwest.com halifax.co.uk"),
    ("=sparkasse|=commerzbank|deutsche bank|=postbank|volksbank|=ing|credit agricole|bnp paribas|societe generale|intesa sanpaolo|=unicredit|=rabobank|=abn amro|"
     "millennium bcp|=bradesco|=itau|=nubank|banco do brasil",
     "sparkasse.de commerzbank.de commerzbank.com db.com deutsche-bank.de postbank.de vr.de volksbank.de ing.com ing.es ing.de ing.nl credit-agricole.fr bnpparibas.com bnpparibas.fr "
     "bnpparibas.net societegenerale.fr societegenerale.com intesasanpaolo.com unicredit.it unicreditgroup.eu rabobank.nl abnamro.nl abnamro.com millenniumbcp.pt "
     "bradesco.com.br itau.com.br itau-unibanco.com.br nubank.com.br bb.com.br"),
    # crypto
    ("coinbase|metamask|trust wallet|blockchain com|=ledger|=trezor|=binance|=kraken|=opensea|=exodus|=phantom|=bitpanda|=crypto com|=bybit|=uniswap|walletconnect",
     "coinbase.com metamask.io trustwallet.com blockchain.com ledger.com trezor.io binance.com kraken.com opensea.io exodus.com exodus.io phantom.app phantom.com bitpanda.com crypto.com "
     "bybit.com uniswap.org walletconnect.com walletconnect.org walletconnect.network"),
    # accounts, cloud, signatures
    ("microsoft|office 365|microsoft 365|=outlook|=onedrive|=sharepoint|=teams|=windows",
     "microsoft.com microsoftonline.com office.com office365.com outlook.com live.com sharepoint.com sharepointonline.com microsoftstoreemail.com"),
    ("=google|google drive|google workspace|=gmail|=youtube", "google.com gmail.com youtube.com googlemail.com"),
    ("=apple|apple id|icloud", "apple.com icloud.com me.com"),
    ("=amazon|amazon prime|amazon web services|=aws", "amazon.com amazon.es amazon.de amazon.co.uk amazon.fr amazon.it amazon.nl amazon.com.br amazon.ca amazonaws.com aws.amazon.com primevideo.com "
                                                       "amazon.co.jp amazon.in amazon.com.mx"),
    ("docusign|dropbox|wetransfer|=adobe|adobe sign|adobe acrobat|=zoom", "docusign.com docusign.net dropbox.com dropboxmail.com wetransfer.com adobe.com adobesign.com zoom.us zoom.com"),
    ("mcafee|=norton|norton antivirus|norton 360|norton lifelock|geek squad|=avast|=kaspersky|totalav",
     "mcafee.com norton.com nortonlifelock.com gendigital.com lifelock.com geeksquad.com bestbuy.com avast.com kaspersky.com totalav.com"),
    ("facebook|instagram|whatsapp|linkedin|tiktok|=meta|meta business|=telegram|=twitter|=snapchat",
     "facebook.com facebookmail.com fb.com metamail.com meta.com instagram.com whatsapp.com linkedin.com tiktok.com telegram.org x.com twitter.com snapchat.com"),
    # streaming, travel, shops
    ("netflix|=spotify|disney plus|=disney|=hbo max|=dazn|=twitch|=steam|playstation|=roblox",
     "netflix.com spotify.com disneyplus.com disney.com hbomax.com max.com dazn.com twitch.tv steampowered.com playstation.com playstationemail.com sony.com roblox.com"),
    ("booking com|=booking|airbnb|=ryanair|=vueling|=iberia|=renfe|=expedia|=lufthansa",
     "booking.com airbnb.com ryanair.com vueling.com iberia.com iberia.es renfe.com renfe.es expedia.com lufthansa.com"),
    ("=ebay|=shein|=temu|=aliexpress|=zalando|=decathlon|=ikea|=mercadona|=lidl|=aldi|=edeka|=rewe|=costco|costco wholesale|=walmart|=sephora|el corte ingles|=carrefour|media markt|"
     "=mediamarkt|=home depot|=lowes|=wallapop|=vinted|=milanuncios|=leroy merlin",
     "ebay.com ebay.es ebay.de ebay.co.uk shein.com sheinemail.com temu.com temuemail.com aliexpress.com zalando.com zalando.de zalando.es decathlon.com decathlon.es decathlon.de "
     "decathlon.net ikea.com mercadona.es mercadona.com lidl.com lidl.de lidl.es lidl-mail.de aldi.com aldi.es aldi-sued.de aldi-nord.de edeka.de rewe.de costco.com walmart.com sephora.com "
     "sephora.es sephora.de elcorteingles.es carrefour.es carrefour.com carrefour.fr mediamarkt.com mediamarkt.es mediamarkt.de homedepot.com lowes.com wallapop.com vinted.com "
     "vinted.es milanuncios.com leroymerlin.es leroymerlin.fr"),
)

# words a sender adds to its own name; with only these around, a strict name is the brand speaking
_GENERIC = frozenset("""
a al and bei by com compte cuenta da das de del della den der des di die do du e el en et for from fur i il la las le les los o of our para per por su the to tu und von vom y your
account accounts alert alerts app atencion atendimento aviso avisos bank banca banco banque billing business centre center central centro certificado client cliente clientes clients club com
comunicacion comunicaciones confirmation contact correo customer customers department delivery departamento desk digital email entrega envio envios equipo equipe expedition express factura
facturacion facturas fidelity gestion group grupo gmbh gutschein help helpdesk id inc info informacion information informa invoice itunes kundenservice kundendienst limited live llc login logistica
ltd mail mailer member message messages mitteilung mobile multa multas news newsletter no noreply notice noticia noticias notificacion notificaciones notificacoes notification notifications notify
official oficial online oficina order orders pack package paket parcel pago pagos pay payment payments plus portal post prime pro promo promociones reply responder reward rewards sa sas sede
secure security seguridad seguro service services servicio servicios servizio servizi serviceteam shipment shipping shop sl soporte spa status store subscription suporte support system tarifas team
tienda tracking update updates usa uk us es eu fr it pt br mx wallet web welcome www zahlung zentrale rabatte angebote angebot premium suscripcion renovacion abonnement
""".split())
# somebody who works with the brand, not the brand
_RELATED = re.compile(r"\b(partner|partners|socio|distribuidor|distribuidora|reseller|integrador|integrator|consultor|consultora|consulting|consultant|consultants|specialist|especialistas?|expert|experts|"
                      r"expertos?|community|comunidad|users?|usuarios|user group|academy|academia|training|formacion|curso|cursos|via|for|para|vs|alternative|jobs|empleo|careers|news|noticias|weekly|blog)\b")
# names of the downloaded list that are also ordinary words: a sender called like that says nothing
_WORDS = frozenset("""
accountable alchemy affinity allegro aspiration attentive blossom brilliant capsule clipper clubhouse compose cordial delighted element envoyer flourish freelancer glorious guideline headway infinity
localize meister mercury monster obsidian overdrive panther particle peacock personal principal privacy progressive railway republic resolver seamless segment shortcut spaceship speedway tableau
tangerine teamwork teleport travelers universe vitality voyager whimsical
""".split())
# letters of other alphabets that read as Latin ones
_LOOKS = str.maketrans(  # Cyrillic, Greek, Cherokee
    "аеорсухіјѕԁһӏпкмтвнАВЕКМНОРСТХІЅοαικρτυνΑΒΕΖΗΙΚΜΝΟΡΤΥΧᎪᏴᏟᎬᎻᏦᏞᎷᏢᏚᎢᏙᎳᏃᎫᎠᎡᏀ", "aeopcyxijsdhlnkmtbhabekmhopctxisoaikptuvabezhikmnoptyxabcehklmpstvwzjdrg")


def plain(text: str) -> str:
    """``text`` as it reads: no accents, invisible or combining marks, styled letters as plain ones, ``S P I N`` as ``spin``."""
    s = unicodedata.normalize("NFKC", re.sub("[™®©℠]", " ", text or "")).translate(_LOOKS)
    s = "".join(c for c in unicodedata.normalize("NFKD", s) if unicodedata.category(c) not in ("Mn", "Me", "Cf", "Cc"))
    s = re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()
    return re.sub(r"\b(?:[a-z0-9] ){3,}[a-z0-9]\b", lambda m: m.group(0).replace(" ", ""), s)


@lru_cache(maxsize=1)
def _builtin() -> tuple[dict[str, tuple[bool, frozenset[str]]], re.Pattern[str]]:
    table: dict[str, tuple[bool, frozenset[str]]] = {}
    for names, domains in BUILTIN:
        doms = frozenset(domains.split())
        for n in names.split("|"):
            table[n.lstrip("=")] = (n.startswith("="), doms)
    rx = re.compile(r"\b(" + "|".join(re.escape(n) for n in sorted(table, key=len, reverse=True)) + r")\b")
    return table, rx


@lru_cache(maxsize=2)
def _downloaded(path: str, _mtime: float) -> dict[str, frozenset[str]]:
    out: dict[str, set[str]] = {}
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return {}
    for line in lines:
        dom, _, name = line.partition("\t")
        n = plain(name)
        if " " not in n and (len(n) < 7 or n in _WORDS) or n.isdigit() or set(n.split()) <= _GENERIC:      # "Bill", "Clear", "Monster"
            continue
        if len(n) >= 4:
            out.setdefault(n, set()).add(dom)
    return {k: frozenset(v) for k, v in out.items()}


def downloaded() -> dict[str, frozenset[str]]:
    from . import mailintel
    p = mailintel._file("brands")
    try:
        return _downloaded(str(p), p.stat().st_mtime)
    except OSError:
        return {}


def _bare(words: str, name: str) -> bool:
    """``words`` is ``name`` and nothing else but generic words."""
    rest = re.sub(rf"\b{re.escape(name)}\b", " ", words, count=1).split()
    return all(w in _GENERIC or w.isdigit() and len(w) <= 4 for w in rest) and len(rest) <= 6


def named(text: str) -> tuple[str, frozenset[str]] | None:
    """The brand ``text`` presents itself as, with its domains, or None."""
    p = plain(text)
    if not p or _RELATED.search(p):
        return None
    table, rx = _builtin()
    for m in rx.finditer(p):
        strict, doms = table[m.group(1)]
        if not strict or _bare(p, m.group(1)):
            return m.group(1), doms
    down = downloaded()
    words = p.split()
    if down and len(words) <= 9:
        for n in range(len(words), 0, -1):                # the longest name first: "Contoso Bank Support" is Contoso Bank
            for i in range(len(words) - n + 1):
                cand = " ".join(words[i:i + n])
                if cand in down and _bare(p, cand):
                    return cand, down[cand]
    return None


def sure(name: str) -> bool:
    """A brand of the built-in list, or a name of several words: not one that could be somebody else's."""
    return name in _builtin()[0] or " " in name


def belongs(domain: str, name: str, domains: frozenset[str] | set[str]) -> bool:
    """``domain`` is one of the brand's: listed, its name in another country, or its name with something that is not bait
    (``brandmail.com``; ``brand-login.com`` is not)."""
    from . import mailintel, similarity, tlds
    from .mailengine import _registrable
    h = (domain or "").lower().strip(".")
    reg = _registrable(h)
    if not re.fullmatch(r"(?:[\w-]+\.)+[\w-]+", h) or not tlds.is_known(h.rsplit(".", 1)[-1]):      # "Correios <x@correios>"
        return False
    if any(h == d or h.endswith("." + d) for d in domains):
        return True
    if not reg or mailintel.tld_abused(reg):
        return False
    label = reg.split(".")[0]
    own = {d.split(".")[0] for d in domains} | {name.replace(" ", "")}
    if label in own:
        return True
    lures = similarity.LURE_WORDS - {"mail", "email", "store", "shop"}        # brandmail.com is how many of them send
    for o in own:
        rest = label.replace(o, "-") if len(o) >= 5 and o in label else ""
        if rest and not set(re.split(r"[-_\d]+", rest)) & lures and not any(len(w) >= 6 and w in rest for w in lures):
            return True
    return False


def known_domain(domain: str) -> bool:
    """``domain`` is one of a company or public body of the lists."""
    from .mailengine import _registrable
    h = (domain or "").lower().strip(".")
    reg = _registrable(h)
    return bool(reg) and (any(h == d or h.endswith("." + d) for _strict, doms in _builtin()[0].values() for d in doms) or any(reg in doms for doms in downloaded().values()))


def parse(text: str) -> set[str]:
    """2FA Directory's v3 ``all.json`` ([[name, {domain, additional-domains…}]…]) → "domain<TAB>name" lines."""
    import json
    out: set[str] = set()
    try:
        data: Any = json.loads(text)
    except ValueError:
        return out
    for item in data if isinstance(data, list) else []:
        if not (isinstance(item, list) and len(item) == 2 and isinstance(item[0], str) and isinstance(item[1], dict)):
            continue
        name = re.sub(r"\s+", " ", item[0]).strip()[:80]
        more = item[1].get("additional-domains")
        for d in [item[1].get("domain"), *(more if isinstance(more, list) else [])]:
            if name and isinstance(d, str) and re.fullmatch(r"[a-z0-9.-]{3,100}", d.lower()):
                out.add(f"{d.lower()}\t{name}")
    return out
