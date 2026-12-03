import base64
import os
import secrets
import string
from dataclasses import dataclass
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

#cool word list
DICEWARE_WORDS = [
    "abacus", "abdomen", "abdominal", "abide", "abiding", "ability", "ablaze", "able",
    "abnormal", "abrasion", "abrasive", "abreast", "abridge", "abroad", "abruptly", "absence",
    "absentee", "absently", "absinthe", "absolute", "absolve", "abstain", "abstract", "absurd",
    "accent", "acclaim", "acclimate", "accompany", "account", "accuracy", "accurate", "accustom",
    "acetone", "achiness", "aching", "acid", "acorn", "acquaint", "acquire", "acre",
    "acrobat", "acronym", "acting", "action", "activate", "activator", "active", "activism",
    "activist", "activity", "actress", "acts", "acutely", "acuteness", "aeration", "aerobics",
    "aerosol", "aerospace", "afar", "affair", "affected", "affecting", "affection", "affidavit",
    "affiliate", "affirm", "affix", "afflicted", "affluent", "afford", "affront", "aflame",
    "afloat", "afoot", "afraid", "afterglow", "afterlife", "aftermath", "aftermost", "afternoon",
    "aged", "ageless", "agency", "agenda", "agent", "aggregate", "aghast", "agile",
    "agility", "aging", "agnostic", "agonize", "agonizing", "agony", "agreeable", "agreeably",
    "agreed", "agreeing", "agreement", "aground", "ahead", "ahoy", "aide", "aids",
    "aim", "ajar", "alabaster", "alarm", "albatross", "album", "alfalfa", "algebra",
    "algorithm", "alias", "alibi", "alienable", "alienate", "aliens", "alike", "alive",
    "alkaline", "alkalize", "almanac", "almighty", "almost", "aloe", "aloft", "aloha",
    "alone", "alongside", "aloof", "alphabet", "alpine", "already", "also", "altar",
    "altered", "altering", "alternate", "although", "altitude", "alto", "aluminum", "alumni",
    "always", "amaretto", "amaze", "amazingly", "amber", "ambiance", "ambiguity", "ambiguous",
    "ambition", "ambitious", "ambulance", "ambush", "amendable", "amendment", "amends", "amenity",
    "amiable", "amicably", "amid", "amigo", "amino", "amiss", "ammonia", "ammonium",
    "amnesty", "amniotic", "among", "amount", "amperage", "ample", "amplifier", "amplify",
    "amply", "amuck", "amulet", "amusable", "amused", "amusement", "amuser", "amusing",
    "anaconda", "anaerobic", "anagram", "anatomist", "anatomy", "anchor", "anchovy", "ancient",
    "android", "anemia", "anemic", "aneurysm", "anew", "angel", "angelic", "anger",
    "angled", "angler", "angles", "angling", "angrily", "angriness", "anguished", "angular",
    "animal", "animate", "animating", "animation", "animator", "anime", "animosity", "ankle",
    "annex", "annotate", "announcer", "annoying", "annually", "annuity", "anointer", "another",
    "answering", "antacid", "antarctic", "anteater", "antelope", "antennae", "anthem", "anthill",
    "anthology", "antibody", "antics", "antidote", "antihero", "antiquely", "antiques", "antiquity",
    "antirust", "antitoxic", "antitrust", "antiviral", "antivirus", "antler", "antonym", "antsy",
    #B, son im crine
    "baboon", "backbone", "backdrop", "backfire", "background", "backhand", "backlash", "backpack", "backpedal",
    "backseat", "backside", "backspace", "backstage", "backtrack", "backup", "bacon", "bacteria", "banish",
    "badger", "badminton", "baffle", "bagel", "baggy", "bailiff", "bailout", "baiting", "banner", "banquet",
    "banter", "baptism", "barbecue", "barber", "barefoot", "barely", "bargain", "barkeeper", "barnyard",
    "barometer", "barricade", "barrier", "barrister", "bartender", "baseball", "baseline", "basement", "bashful",
    "basil", "basin", "basis", "basket", "bassinet", "bastion", "bathtub", "battalion", "battery", "battlefield",
    "battleground", "battlement", "battleship", "bayonet", "bazooka", "beacon", "beadwork", "beagle", "beaker",
    "beaming", "beanstalk", "bearable", "beard", "beastly", "beatific", "beating", "beautify", "beautiful",
    "beauty", "beaver", "becalm", "because", "beckon", "become", "bedazzle", "bedding", "bedecked",
    "bedlam", "bedrock", "beside", "besiege", "besmirch", "bestow", "betroth", "between", "beverage", "bewilder",
    "bewitch", "beyond", "bicycle", "bifocal", "biggest", "bilingual", "billboard", "billfold", "billowy",
    "billion", "billiards", "bimetal", "bimonthly", "binary", "bindle", "biography", "biologist", "biopsy",
    "bipolar", "birch", "birdbath", "birdcage", "birdhouse", "birdseed", "birthdate", "birthday", "birthmark",  
    "barometer", "baron", "barrack", "barrel", "barricade", "barrier", "bartender", "basalt", "barium", "barking",
    "barley", "barricade", "barter", "basement", "bashful", "basil", "basketball", "bassinet", "bank", "back",
    "backstroke", "backward", "backwater", "bailiff", "boldness", "bald", "balding", "ballet", "baloon", "balm",
    "balmy", "balsam", "bamboo", "banal", "British", "broke", "bandage", "banker", "baptism", "baptize", "bararity",
    #Cool C
    "cabaret", "cabbage", "cabin", "cabinet", "cable", "caboose", "catus", "cadence", "cadet", "cafeteria",
    "caffeine", "cage", "calcium", "calculate", "calendar", "caliber", "calligraphy", "calmness", "calorie",
    "camel", "cameo", "camera", "camouflage", "campaign", "campgire", "campus", "canal", "canary", "cancel",
    "cancer", "candid", "candidate", "candle", "candor", "candy", "canine", "canister", "cannibal", "cannon",
    "canoe", "canopy", "canteen", "canvas", "canyon", "capable", "capacity", "cape", "capillary", "concoction", 
    "capitol", "captive", "capture", "caravan", "carbon", "cardiac", "cardinal", "careful", "careless", "caress",
    "caretaker", "cargo", "caribou", "carnival", "carnivore", "carpenter", "carpet", "carriage", "carrier",
    "carrot", "carry", "cartel", "cartilage", "cartoon", "carve", "cascade", "casein", "cashew", "casino",
    "casket", "cassette", "castaway", "caster", "castle", "casual", "catacomb", "catalog", "catalyst",
    "catapult", "cataract", "catastrophe", "catcher", "category", "caterpillar", "catfish", "cathode", "cathedral",
    "catholic", "catnap", "catnip", "catsup", "corn", "churn", "crank", "cranky", "cramp", "crane", "crash", "crate",
    "catwalk", "caucus", "cauldron", "cauliflower", "causeway", "caution", "cavalier", "cavern", "caviar", "cavity",
    "cease", "cedar", "celebrate", "celery", "celestial", "cellar", "cellist", "cello", "cement", "cemetery", 
    "censor", "census", "centaur", "center", "central", "century", "ceramic", "cereal", "ceremony", "certain",
    "certainty", "certificate", "certify", "cervical", "cessation", "chafe", "chaff", "chain", "chairman",
    "chairperson", "chairwoman", "chalkboard", "challenge", "chamber", "chameleon", "champion", "chance",
    "change", "channel", "chant", "chaos", "chapel", "chapter", "character", "charcoal", "charge", "charity",
    "charm", "charmer", "chart", "charter", "chase", "chasm", "chassis", "chaste", "chatroom", "chauffeur",
    #D for uhh thingy?
    "dodge", "dash", "dashing", "data", "database", "datebook", "daycare", "daydream", "daylight", "deadline",
    "dealership", "dean", "dear", "death", "debate", "debris", "debt", "debug", "debunk", "decade", "decaf",
    "decagon", "decay", "deceit", "decent", "deception", "decibel", "decide", "decimal", "decision", "deck",
    "declare", "decline", "decode", "decompose", "decorate", "decrease", "dedicate", "deduce", "deed", "deem",
    "deep", "deepen", "deer", "dear", "deface", "default", "defeat", "defecate", "defend", "defense", "defer",
    "defiance", "defiant", "defibrillator", "deficit", "define", "deflate", "deflect", "defogger", "defogging",
    "defog", "defogged", "defoggers", "dwindle", "dwell", "dwindling", "dwindled", "dwindles", "dwindler",
    "dark", "daring", "darn", "dart", "dankmemer", "dunk", "duke", "dune", "dungeon", "dung", "dunking", "dunno",
    "dashboard", "dashcam", "dashiki", "dashing", "dastardly", "datacenter", "dip", "diploma", "diplomat", "diplomacy",
    "diplomatic", "diplomatically", "diplomatist", "diplomats", "diplomacy", "diplomatical", "diplomatist", "diplomats",
    "dank", "dapper", "dapple", "daringly", "darken", "darkened", "darkening", "darkens", "darkish", "darkly", "darkness",
    #a section dedicated to Darley :3
    "Darley", "hi", "hello", "my", "beautiful", "friend", "maybe", "one", "day", "you'll", "see", "this", "when", "we",
    "might", "be", "no", "longer", "together", "but", "I", "hope", "you", "know", "that", "I", "will", "always", "love",
    "and", "I", "will", "never", "forget", "ya", ":3", "just", "know", "that", "I", "will", "always", "be", "there", "for",
    "you", "as", "long", "as", "I", "can", "call", "you", "Darlin", "<3"
    #E for bacon and eggs that you should send me, trust
    "eggplant", "eggshell", "eggnog", "eggs", "egret", "eight", "eighty", "eighteen", "eighth", "eighty-eight",
    "eiffel", "eject", "elaborate", "elastic", "elated", "elderly", "elect", "election", "electric", "electron",
    "elegant", "element", "elephant", "elevate", "eligible", "eliminate", "elite", "elixir", "ellipse", "embargo",
    "embark", "embassy", "embed", "embellish", "ember", "emblem", "embody", "embrace", "embroder", "embryo", "emerge",
    "emergency", "emigrant", "emigrate", "eminence", "eminent", "emit", "emotion", "empathy", "emperor", "emphasis",
    "empire", "employ", "employee", "employer", "employment", "empower", "empty", "enable", "enact", "enchant",
    "enclose", "encode", "encompass", "encounter", "encourage", "endanger", "endeavor", "endorse", "endow", "endurance",
    "endure", "enemy", "energy", "enforce", "engage", "engine", "engineer", "enhance", "enigma", "enjoy",
    "enlist", "enlighten", "enormous", "enough", "enrage", "enrich", "enroll", "enslave", "ensure", "entail",
    "enter", "enterprise", "entertain", "enthrall", "enthusiasm", "entice", "entire", "entitle", "entity", "entrance",
    #F for funky stuff
    "fable", "fabric", "facade", "face", "facet", "facilitate", "facility", "fact", "factor", "factory", "factual",
    "faculty", "fade", "fading", "fail", "failure", "faint", "fair", "fairly", "faith", "faithful", "fake", "fallacy",
    "falling", "fallow", "false", "fame", "familiar", "family", "famine", "famous", "fanatic", "fancy", "fantasy", 
    "farce", "firewall", "fascinate", "fashion", "fasten", "fatal", "fate", "father", "fatigue", "fault", "favor", "favorite",
    "feasible", "feature", "federal", "federation", "fee", "feeble", "feed", "feedback", "feel", "feeling", "feign",
    "feint", "feline", "fell", "fellow", "felony", "female", "feminine", "feminist", "femur", "fence", "fender",
    "feral", "ferment", "ferocious", "ferocity", "ferry", "fertile", "fertilize", "fervent", "fervor", "festival",
    "fetch", "fetus", "feudal", "fever", "few", "fiber", "fiction", "fiddle", "fax", "faintly", "faintness", "fairness",
    "faithfully", "faithfulness", "falsely", "father", "fatherhood", "fatherly", "fanthom", "fascism", "fascist", "fashionable",
    #G for gun that goes pew pew
    "gadget", "gaffe", "gaggle", "gain", "gala", "galaxy", "gale", "gallery", "gallop", "galore", "gambit", "gamble",
    "game", "gamut", "gang", "gargantuan", "garlic", "garment", "garnish", "garrison", "garter", "gasoline",
    "gather", "gauge", "gauntlet", "gavel", "gawk", "gazebo", "gazelle", "gearbox", "gecko", "geeky", "geisha",
    "gelatin", "gemstone", "general", "generate", "generic", "generous", "genesis", "genetic", "genius",
    "genre", "gentle", "genuine", "geography", "geology", "geometry", "geranium", "germinate", "gesture", "getaway",
    "ghost", "giant", "gibberish", "giddy", "gifted", "giggle", "giraffe", "gridle", "glisten", "glitter", "gloomy",
    "glorious", "glory", "glossary", "glove", "glow", "glucose", "glue", "glum", "gnarled", "gnome", "goblet",
    "goblin", "goddess", "godfather", "godmother", "godsend", "goggle", "golden", "golfing", "gondola", "goodbye",
    "goodness", "goodwill", "goosebumps", "gopher", "gorgeous", "gorilla", "gospel", "gossip", "gouge", "govern",
    "government", "gown", "grabber", "graceful", "gracious", "gradient", "graduate", "grainy", "grandchild",
    #H for honey and ham
    "habitat", "habitual", "hacker", "haggard", "hailstorm", "haircut", "hairline", "hairpin", "halberd",
    "halcyon", "hale", "halfway", "hallmark", "hallway", "halo", "halt", "halter", "hamburger", "hammer", 
    "handbag", "handbook", "handcuff", "handful", "handgun", "handicap", "handle", "handsome", "handshake",
    "handstand", "handwriting", "hangar", "happen", "happiness", "harbor", "hardcover", "hardship", "hardware",
    "harmful", "harmony", "harpoon", "harsh", "harvest", "hashtag", "hassle", "hasty", "hatchet", "hatchery",
    "hat", "hash", "hatch", "hatchling", "hatred", "haunt", "haunted", "haunting", "haven", "hazard", "hazelnut",
    "hazardous", "hazy", "headache", "headband", "headboard", "headlight", "headline", "headphoens", "headquarters",
    "headset", "headstone", "headway", "headwind", "heal", "health", "healthy", "heap", "hearing", "heart",
    "heartbeat", "hearth", "heartland", "heartless", "heartsick", "hearty", "heatwave", "heavenly", "heavily",
    "heaviness", "heavyweight", "hedge", "hedgehog", "heedful", "heedless", "hefty", "heighten", "heightened",
    #I for interesting stuff
    #placeholder placeholder placeholder
    #placeholder placeholder placeholder
    #x for xcode cuz idk
    "xenon", "xerox", "xylophone", "xenophobia", "xenophile", "xenolith", "xenogenesis", "xenograft", "xenobiotic"
    #Z for cool zebra
    "zeal", "zealous", "zebra", "zenith", "zephyr", "zero", "zest", "zigzag", "zinc", "zing", "zipper", "zodiac"
]


@dataclass
class PasswordPolicy:
    length: int = 20
    min_upper: int = 2
    min_lower: int = 2
    min_digits: int = 2
    min_symbols: int = 2
    exclude_ambiguous: bool = True
    custom_symbols: str = "!@#$%^&*()-_=+[]{}|;:,.<>?"


class PasswordGenerator:
    AMBIGUOUS_CHARS = "0O1lI"

    @classmethod
    def generate_random(cls, policy: PasswordPolicy) -> str:
        minimums = (
            policy.min_upper,
            policy.min_lower,
            policy.min_digits,
            policy.min_symbols,
        )
        if any(not isinstance(value, int) or value < 0 for value in minimums):
            raise ValueError("Minimum character counts must be non-negative integers.")
        if not isinstance(policy.length, int) or policy.length < 0:
            raise ValueError("Password length must be a non-negative integer.")

        total_min = (
            policy.min_upper
            + policy.min_lower
            + policy.min_digits
            + policy.min_symbols
        )
        if policy.length < total_min:
            raise ValueError(
                f"Password length ({policy.length}) cannot be less than sum of minimums ({total_min})."
            )

        upper = cls._filter_chars(string.ascii_uppercase, policy.exclude_ambiguous)
        lower = cls._filter_chars(string.ascii_lowercase, policy.exclude_ambiguous)
        digits = cls._filter_chars(string.digits, policy.exclude_ambiguous)
        symbols = cls._filter_chars(policy.custom_symbols, policy.exclude_ambiguous)

        if not any([upper, lower, digits, symbols]):
            raise ValueError("Character pool is empty. Adjust your policy rules.")

        required_pools = (
            (policy.min_upper, upper, "uppercase"),
            (policy.min_lower, lower, "lowercase"),
            (policy.min_digits, digits, "digits"),
            (policy.min_symbols, symbols, "symbols"),
        )
        for minimum, pool, name in required_pools:
            if minimum > 0 and not pool:
                raise ValueError(f"The {name} character pool is empty. Adjust your policy rules.")

        chars = []
        if policy.min_upper > 0:
            chars.extend(secrets.choice(upper) for _ in range(policy.min_upper))
        if policy.min_lower > 0:
            chars.extend(secrets.choice(lower) for _ in range(policy.min_lower))
        if policy.min_digits > 0:
            chars.extend(secrets.choice(digits) for _ in range(policy.min_digits))
        if policy.min_symbols > 0:
            chars.extend(secrets.choice(symbols) for _ in range(policy.min_symbols))

        pool = ""
        if policy.min_upper > 0 or total_min == 0:
            pool += upper
        if policy.min_lower > 0 or total_min == 0:
            pool += lower
        if policy.min_digits > 0 or total_min == 0:
            pool += digits
        if policy.min_symbols > 0 or total_min == 0:
            pool += symbols

        remaining = policy.length - len(chars)
        chars.extend(secrets.choice(pool) for _ in range(remaining))

        secrets.SystemRandom().shuffle(chars)
        return "".join(chars)

    @staticmethod
    def generate_passphrase(
        num_words: int = 5,
        separator: str = "-",
        capitalize: bool = True,
        include_number: bool = True,
    ) -> str:
        if num_words < 3:
            raise ValueError("Passphrases should contain at least 3 words for security.")

        words = [secrets.choice(DICEWARE_WORDS) for _ in range(num_words)]
        if capitalize:
            words = [w.capitalize() for w in words]

        if include_number:
            idx = secrets.randbelow(len(words))
            words[idx] = f"{words[idx]}{secrets.randbelow(100)}"

        return separator.join(words)

    @classmethod
    def _filter_chars(cls, chars: str, exclude_ambigous: bool) -> str:
        if not exclude_ambigous:
            return chars
        return "".join(c for c in chars if c not in cls.AMBIGUOUS_CHARS)

class VaultCrypto:
    ITERATIONS = 600_000

    @classmethod
    def derive_key(cls, master_password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt = salt,
            iterations=cls.ITERATIONS,
        )
        return kdf.derive(master_password.encode("utf-8"))

    @staticmethod
    def generate_salt() -> bytes:
        return os.urandom(16)

    @staticmethod
    def encrypt(plaintext: str, key: bytes) -> str:
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
        return base64.b64encode(nonce + ciphertext).decode("utf-8")

    @staticmethod
    def decrypt(token: str, key: bytes) -> str:
        raw = base64.b64decode(token.encode("utf-8"))
        nonce, ciphertext = raw[:12], raw[12:]
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8")