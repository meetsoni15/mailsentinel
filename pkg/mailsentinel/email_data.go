package mailsentinel

var defaultDisposableDomains = map[string]bool{
	"0-mail.com": true, "10minutemail.com": true, "10minutemail.net": true,
	"20minutemail.com": true, "33mail.com": true, "anonbox.net": true,
	"anonymbox.com": true, "antichef.com": true, "bouncr.com": true,
	"bugmenot.com": true, "byom.de": true, "crazymailing.com": true,
	"deadaddress.com": true, "discard.email": true, "discardmail.com": true,
	"discardmail.de": true, "disposable.cf": true, "disposableinbox.com": true,
	"dispostable.com": true, "dropmail.me": true, "dumpmail.de": true,
	"easytrashmail.com": true, "emailias.com": true, "emailtemporario.com.br": true,
	"eyepaste.com": true, "fakeinbox.com": true, "fakemail.fr": true,
	"fakemailz.com": true, "filzmail.com": true, "getairmail.com": true,
	"ghosttexter.de": true, "gishpuppy.com": true, "guerrillamail.biz": true,
	"guerrillamail.com": true, "guerrillamail.de": true, "guerrillamail.info": true,
	"guerrillamail.net": true, "guerrillamail.org": true, "harakirimail.com": true,
	"hidemail.de": true, "incognitomail.com": true, "jetable.com": true,
	"jetable.org": true, "kasmail.com": true, "maildrop.cc": true,
	"maildrop.cf": true, "mailhazard.com": true, "mailinater.com": true,
	"mailinator.com": true, "mailinator.net": true, "mailinator.org": true,
	"mailinator2.com": true, "mailnesia.com": true, "mailnull.com": true,
	"mailscrap.com": true, "meltmail.com": true, "mintemail.com": true,
	"mohmal.com": true, "mytemp.email": true, "mytrashmail.com": true,
	"nada.ltd": true, "nobulk.com": true, "nomail.pw": true,
	"nowmymail.com": true, "objectmail.com": true, "onewaymail.com": true,
	"pookmail.com": true, "quickinbox.com": true, "sharklasers.com": true,
	"shitmail.me": true, "spam4.me": true, "spamavert.com": true,
	"spambob.com": true, "spambog.com": true, "spamex.com": true,
	"spamfree24.org": true, "spamgourmet.com": true, "spamhole.com": true,
	"spaml.com": true, "spammotel.com": true, "teleworm.us": true,
	"temp-mail.org": true, "temp-mail.ru": true, "tempail.com": true,
	"tempemail.net": true, "tempinbox.com": true, "tempmail.eu": true,
	"tempmail.it": true, "throwaway.email": true, "trash-mail.com": true,
	"trash-me.com": true, "trashmail.at": true, "trashmail.com": true,
	"trashmail.de": true, "trashmail.net": true, "trashmailer.com": true,
	"yopmail.com": true, "yopmail.fr": true, "yopmail.net": true,
	"zehnminutenmail.de": true,
}

var defaultFreeProviders = map[string]bool{
	"gmail.com": true, "googlemail.com": true, "yahoo.com": true,
	"yahoo.co.uk": true, "yahoo.co.in": true, "yahoo.fr": true,
	"yahoo.de": true, "outlook.com": true, "hotmail.com": true,
	"hotmail.co.uk": true, "live.com": true, "msn.com": true,
	"aol.com": true, "aim.com": true, "icloud.com": true,
	"me.com": true, "mac.com": true, "mail.com": true,
	"protonmail.com": true, "proton.me": true, "pm.me": true,
	"tutanota.com": true, "tuta.io": true, "zoho.com": true,
	"yandex.com": true, "yandex.ru": true, "mail.ru": true,
	"gmx.com": true, "gmx.de": true, "gmx.net": true,
	"web.de": true, "fastmail.com": true,
}

var defaultRolePrefixes = map[string]bool{
	"abuse": true, "admin": true, "administrator": true,
	"billing": true, "compliance": true, "contact": true,
	"devnull": true, "dns": true, "ftp": true,
	"help": true, "hostmaster": true, "hr": true,
	"info": true, "infrastructure": true, "jobs": true,
	"legal": true, "mailer-daemon": true, "marketing": true,
	"media": true, "noc": true, "no-reply": true,
	"noreply": true, "office": true, "phishing": true,
	"postmaster": true, "privacy": true, "reception": true,
	"root": true, "sales": true, "security": true,
	"spam": true, "subscribe": true, "support": true,
	"sysadmin": true, "tech": true, "unsubscribe": true,
	"webmaster": true, "www": true,
}

// Reference domains used for typo-squatting and lookalike similarity checks.
var referenceDomains = []string{
	"gmail.com", "googlemail.com", "outlook.com", "hotmail.com",
	"live.com", "yahoo.com", "icloud.com", "proton.me",
	"protonmail.com", "aol.com", "zoho.com", "fastmail.com",
	"gmx.com", "yandex.com", "google.com", "microsoft.com",
	"apple.com", "amazon.com", "paypal.com", "github.com",
}

var defaultHomoglyphs = map[rune]struct {
	latin  rune
	script string
}{
	'\u0430': {'a', "Cyrillic"}, '\u0435': {'e', "Cyrillic"},
	'\u043e': {'o', "Cyrillic"}, '\u0440': {'p', "Cyrillic"},
	'\u0441': {'c', "Cyrillic"}, '\u0443': {'y', "Cyrillic"},
	'\u0445': {'x', "Cyrillic"}, '\u0455': {'s', "Cyrillic"},
	'\u0456': {'i', "Cyrillic"}, '\u0458': {'j', "Cyrillic"},
	'\u04bb': {'h', "Cyrillic"}, '\u0501': {'d', "Cyrillic"},
	'\u03b1': {'a', "Greek"}, '\u03b5': {'e', "Greek"},
	'\u03bf': {'o', "Greek"}, '\u03c1': {'p', "Greek"},
	'\u03b9': {'i', "Greek"}, '\u0131': {'i', "Latin Extended"},
	'\u1d00': {'a', "Latin Extended"},
}
