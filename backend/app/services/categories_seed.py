import re
from typing import Any, Dict, List
from sqlalchemy.orm import Session
from app.models.classification import CategoryDefinition


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


# Format: (id, group_code, group_name, name, severity, risk_weight, is_threat, is_restricted, description, keywords)
CATEGORIES_150: List[tuple] = [
    # A. Security Threats (1-20)
    (1, "A", "Security Threats", "Phishing", "critical", 85.0, True, False, "Deceptive site attempting to harvest credentials, tokens, or sensitive user information.", ["phish", "verify-account", "signin-alert", "account-suspended", "login-verify"]),
    (2, "A", "Security Threats", "Spear Phishing", "critical", 90.0, True, False, "Targeted phishing campaign tailored to specific organizations or individuals.", ["sso-verify", "corp-login", "executive-portal", "hr-doc-sign"]),
    (3, "A", "Security Threats", "Credential Theft", "critical", 88.0, True, False, "Page engineered to capture usernames, passwords, MFA codes, or session cookies.", ["credential", "password-reset-urgent", "webmail-auth", "oauth-confirm"]),
    (4, "A", "Security Threats", "Malware", "critical", 92.0, True, False, "URL distributing malicious payloads, droppers, or infected executables.", ["malware", "payload", "trojan", "dropper", ".exe?", ".scr?", "infected"]),
    (5, "A", "Security Threats", "Ransomware", "critical", 95.0, True, False, "Infrastructure linked to ransomware distribution, extortion portals, or key exchange.", ["ransom", "decryptor", "lockbit", "blackcat", "onion-pay"]),
    (6, "A", "Security Threats", "Trojan", "critical", 90.0, True, False, "Disguised software or download endpoint delivering trojanized binaries.", ["trojan", "rat-client", "backdoor", "loader.bin"]),
    (7, "A", "Security Threats", "Spyware", "high", 80.0, True, False, "Software or endpoint performing covert surveillance, keylogging, or telemetry theft.", ["spyware", "keylogger", "stalkerware", "monitor-agent"]),
    (8, "A", "Security Threats", "Adware", "medium", 55.0, True, False, "Aggressive ad-injection or unwanted bundled installer distribution.", ["adware", "pup-installer", "toolbar-bundle", "popunder"]),
    (9, "A", "Security Threats", "Botnet", "critical", 92.0, True, False, "Host participating in or recruiting devices into a coordinated botnet.", ["botnet", "mirai", "zombie-node", "ddos-panel"]),
    (10, "A", "Security Threats", "Command and Control", "critical", 95.0, True, False, "C2 server endpoint used by malware to receive instructions or exfiltrate data.", ["c2-beacon", "gate.php", "panel/tasks", "checkin.php"]),
    (11, "A", "Security Threats", "Exploit Hosting", "critical", 90.0, True, False, "Page serving browser, plugin, or OS exploit kits and weaponized documents.", ["exploit", "cve-", "shellcode", "heap-spray", "weaponized"]),
    (12, "A", "Security Threats", "Drive-by Download", "critical", 88.0, True, False, "Automatic unauthorized download triggered upon page visit without consent.", ["auto-download", "silent-install", "driveby", "forced-dl"]),
    (13, "A", "Security Threats", "Malicious Redirect", "high", 76.0, True, False, "Redirector chain routing visitors to phishing, exploit, or malware destinations.", ["tds-redir", "mal-redir", "out.php?url=", "click-track-evil"]),
    (14, "A", "Security Threats", "Malvertising", "high", 72.0, True, False, "Malicious advertising network or script payload embedded in ad slots.", ["malvertising", "ad-redirect", "rogue-banner"]),
    (15, "A", "Security Threats", "Browser Hijacking", "high", 74.0, True, False, "Page attempting to alter browser settings, search defaults, or install rogue extensions.", ["browser-hijack", "force-extension", "chrome-policy-hack"]),
    (16, "A", "Security Threats", "Fake Update", "high", 82.0, True, False, "Deceptive prompt impersonating browser, Flash, or OS updates to deliver malware.", ["update-browser-now", "critical-flash-update", "chrome-urgent-patch"]),
    (17, "A", "Security Threats", "Tech Support Scam", "high", 78.0, True, False, "Scareware warning claiming system infection and soliciting remote access or payment.", ["windows-defender-alert", "virus-detected-call", "microsoft-support-tollfree"]),
    (18, "A", "Security Threats", "Cryptojacking", "high", 70.0, True, False, "Unauthorized browser-based cryptocurrency mining script or mining pool endpoint.", ["coinhive", "webminer", "cryptonight", "wasm-miner"]),
    (19, "A", "Security Threats", "Data Theft", "critical", 86.0, True, False, "Exfiltration endpoint or skimming infrastructure harvesting payment/personal records.", ["magecart", "exfil", "skim-gate", "cc-collect"]),
    (20, "A", "Security Threats", "Malicious File Hosting", "critical", 85.0, True, False, "File server or bucket actively hosting confirmed malicious archives or binaries.", ["evil-drop", "payload-cdn", "mal-archive"]),

    # B. Fraud and Suspicious Activity (21-40)
    (21, "B", "Fraud and Suspicious Activity", "Online Scam", "high", 75.0, True, False, "Fraudulent scheme deceiving users out of money, goods, or data.", ["scam", "guaranteed-profit", "claim-reward-now"]),
    (22, "B", "Fraud and Suspicious Activity", "Investment Scam", "high", 78.0, True, False, "Fraudulent crypto, forex, or high-yield investment scheme.", ["double-bitcoin", "guaranteed-roi", "ai-trading-bot-profit"]),
    (23, "B", "Fraud and Suspicious Activity", "Financial Fraud", "high", 80.0, True, False, "Deceptive financial services or unauthorized wire/loan fraud.", ["instant-loan-no-check", "wire-recovery", "swift-fee"]),
    (24, "B", "Fraud and Suspicious Activity", "Banking Fraud", "critical", 86.0, True, False, "Fraudulent site mimicking banking portals or soliciting account PINs.", ["bank-unlock", "iban-verify", "card-reactivate"]),
    (25, "B", "Fraud and Suspicious Activity", "Payment Fraud", "high", 82.0, True, False, "Fraudulent checkout, invoice manipulation, or payment interception.", ["invoice-overdue-pay", "billing-hold-update", "checkout-verify"]),
    (26, "B", "Fraud and Suspicious Activity", "Identity Theft", "critical", 84.0, True, False, "Site soliciting SSN, passport, KYC documents, or national IDs fraudulently.", ["kyc-urgent-upload", "ssn-confirm", "tax-id-verify"]),
    (27, "B", "Fraud and Suspicious Activity", "Fake Shopping", "high", 72.0, True, False, "Counterfeit or non-delivery online storefront using steep fake discounts.", ["90-off-outlet", "clearance-luxury-sale", "factory-direct-fake"]),
    (28, "B", "Fraud and Suspicious Activity", "Fake Giveaway", "high", 70.0, True, False, "Fraudulent prize, gift card, or celebrity giveaway lure.", ["free-iphone-claim", "giftcard-winner", "spin-to-win-prize"]),
    (29, "B", "Fraud and Suspicious Activity", "Lottery Scam", "high", 72.0, True, False, "Advance-fee lottery or sweepstakes deception.", ["lottery-winner-claim", "mega-prize-fee", "sweepstakes-claim"]),
    (30, "B", "Fraud and Suspicious Activity", "Employment Scam", "medium", 62.0, True, False, "Fake job offer soliciting upfront fees, bank details, or money-mule recruitment.", ["work-from-home-500-daily", "job-fee-deposit", "parcel-mule"]),
    (31, "B", "Fraud and Suspicious Activity", "Romance Scam", "medium", 60.0, True, False, "Social engineering site associated with romance fraud or extortion.", ["lonely-widow-fund", "romance-transfer"]),
    (32, "B", "Fraud and Suspicious Activity", "Charity Scam", "medium", 62.0, True, False, "Fraudulent disaster-relief or charity donation portal.", ["urgent-relief-donate-crypto", "fake-charity"]),
    (33, "B", "Fraud and Suspicious Activity", "Impersonation", "high", 78.0, True, False, "Site impersonating an official institution, executive, or trusted service.", ["official-notice-portal", "support-desk-verify"]),
    (34, "B", "Fraud and Suspicious Activity", "Typosquatting", "high", 74.0, True, False, "Domain registered with intentional misspellings or lookalike characters of popular brands.", ["typosquat"]),
    (35, "B", "Fraud and Suspicious Activity", "Brand Impersonation", "high", 80.0, True, False, "Unauthorized use of a trademarked brand name in domain or page metadata to deceive users.", ["brand-impersonation"]),
    (36, "B", "Fraud and Suspicious Activity", "Domain Spoofing", "high", 78.0, True, False, "Deceptive domain structure mimicking legitimate subdomains or sender domains.", ["domain-spoof"]),
    (37, "B", "Fraud and Suspicious Activity", "Suspicious Shortened URL", "medium", 42.0, False, False, "URL shortener link obscuring the final destination.", ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "is.gd", "cutt.ly", "shorturl.at", "ow.ly"]),
    (38, "B", "Fraud and Suspicious Activity", "Suspicious Redirect Service", "medium", 52.0, False, False, "Open redirector or multi-hop redirect service masking target URLs.", ["redirect=", "redir=", "url=http", "goto=", "target=http"]),
    (39, "B", "Fraud and Suspicious Activity", "Fake Login Portal", "critical", 85.0, True, False, "Unverified authentication form mimicking Microsoft, Google, Apple, or enterprise SSO.", ["login-session-expired", "webmail-signin", "sso-reauth"]),
    (40, "B", "Fraud and Suspicious Activity", "Unverified Website", "low", 25.0, False, False, "Newly observed or unverified website lacking established reputation or clear identity.", ["unverified"]),

    # C. Adult and Restricted Content (41-53)
    (41, "C", "Adult and Restricted Content", "Adult Content", "medium", 35.0, False, True, "General 18+ mature or adult-oriented website.", ["adult", "18plus", "nsfw", "xxx"]),
    (42, "C", "Adult and Restricted Content", "Explicit Content", "medium", 38.0, False, True, "Sexually explicit imagery, media, or adult publications.", ["porn", "explicit", "hentai", "erotic"]),
    (43, "C", "Adult and Restricted Content", "Adult Streaming", "medium", 36.0, False, True, "Adult video streaming and webcam platforms.", ["camgirl", "livecam", "adult-tube", "xxxvideo"]),
    (44, "C", "Adult and Restricted Content", "Adult Dating", "medium", 32.0, False, True, "Adult hookup and mature dating platforms.", ["adult-dating", "hookup", "milf", "flirt18"]),
    (45, "C", "Adult and Restricted Content", "Adult Entertainment", "medium", 30.0, False, True, "Adult clubs, novelty stores, and mature entertainment venues.", ["adult-shop", "lingerie-xxx", "stripclub"]),
    (46, "C", "Adult and Restricted Content", "Escort Services", "medium", 40.0, False, True, "Escort directories and adult companionship listings.", ["escort", "callgirl", "vip-companion"]),
    (47, "C", "Adult and Restricted Content", "Adult Forums", "medium", 34.0, False, True, "Community boards dedicated to adult or NSFW discussion.", ["nsfw-forum", "adult-board"]),
    (48, "C", "Adult and Restricted Content", "Adult Advertising", "medium", 36.0, False, True, "Ad networks serving adult or mature promotional campaigns.", ["adult-ads", "exoclick", "trafficjunky"]),
    (49, "C", "Adult and Restricted Content", "Gambling", "medium", 32.0, False, True, "Real-money wagering and online gambling platforms.", ["gambling", "wager", "jackpot"]),
    (50, "C", "Adult and Restricted Content", "Online Casino", "medium", 34.0, False, True, "Virtual slot machines, poker rooms, and online casinos.", ["casino", "slots", "roulette", "poker-online", "blackjack"]),
    (51, "C", "Adult and Restricted Content", "Sports Betting", "medium", 30.0, False, True, "Sportsbooks and live odds wagering websites.", ["sportsbook", "betting", "odds", "bet365", "draftkings"]),
    (52, "C", "Adult and Restricted Content", "Lottery", "low", 22.0, False, True, "Online lottery ticket sales and draw portals.", ["lottery", "lotto", "powerball"]),
    (53, "C", "Adult and Restricted Content", "Restricted Content", "medium", 35.0, False, True, "Age-gated or policy-restricted content such as tobacco, cannabis, or weapons.", ["vapeshop", "cannabis-dispensary", "age-restricted"]),

    # D. Communication and Social Media (54-63)
    (54, "D", "Communication and Social Media", "Social Networking", "informational", 5.0, False, False, "Consumer social media platforms and profile networks.", ["facebook.com", "instagram.com", "linkedin.com", "tiktok.com", "social"]),
    (55, "D", "Communication and Social Media", "Professional Networking", "informational", 4.0, False, False, "Career, executive, and B2B networking platforms.", ["linkedin", "xing.com", "professional-network"]),
    (56, "D", "Communication and Social Media", "Messaging", "informational", 6.0, False, False, "Real-time chat, instant messaging, and team communication apps.", ["whatsapp", "telegram", "signal.org", "slack.com", "discord.com"]),
    (57, "D", "Communication and Social Media", "Video Communication", "informational", 4.0, False, False, "Video conferencing and virtual meeting platforms.", ["zoom.us", "meet.google", "teams.microsoft", "webex.com"]),
    (58, "D", "Communication and Social Media", "Discussion Forums", "informational", 8.0, False, False, "Public Q&A boards, Reddit-like forums, and threaded discussions.", ["reddit.com", "quora.com", "discourse", "forum"]),
    (59, "D", "Communication and Social Media", "Online Communities", "informational", 7.0, False, False, "Interest groups, fan clubs, and member communities.", ["community", "fandom", "meetup.com"]),
    (60, "D", "Communication and Social Media", "Blogging", "informational", 6.0, False, False, "Publishing platforms, personal blogs, and newsletter hosts.", ["medium.com", "substack.com", "wordpress.com", "blogger.com", "blog"]),
    (61, "D", "Communication and Social Media", "Microblogging", "informational", 6.0, False, False, "Short-form real-time social update feeds.", ["x.com", "twitter.com", "mastodon", "threads.net", "bsky.app"]),
    (62, "D", "Communication and Social Media", "Webmail", "informational", 8.0, False, False, "Browser-based email inbox and messaging portals.", ["mail.google", "outlook.live", "proton.me", "webmail", "roundcube"]),
    (63, "D", "Communication and Social Media", "File Sharing Communities", "low", 18.0, False, False, "User-uploaded file sharing hubs and public link boards.", ["mega.nz", "mediafire", "wetransfer", "anonfiles"]),

    # E. E-Commerce and Business (64-78)
    (64, "E", "E-Commerce and Business", "E-commerce", "informational", 6.0, False, False, "Online storefronts and commercial checkout platforms.", ["shop", "store", "cart", "shopify", "ecommerce"]),
    (65, "E", "E-Commerce and Business", "Online Marketplace", "informational", 6.0, False, False, "Multi-vendor online marketplaces connecting buyers and sellers.", ["amazon.", "ebay.", "etsy.", "alibaba.", "marketplace"]),
    (66, "E", "E-Commerce and Business", "Retail Shopping", "informational", 5.0, False, False, "Direct-to-consumer retail brand websites.", ["walmart.", "target.", "bestbuy.", "retail"]),
    (67, "E", "E-Commerce and Business", "Classifieds", "low", 12.0, False, False, "Local classified ads and peer-to-peer listings.", ["craigslist", "classifieds", "olx."]),
    (68, "E", "E-Commerce and Business", "Auctions", "low", 10.0, False, False, "Online bidding and auction marketplaces.", ["auction", "bidding", "sothebys"]),
    (69, "E", "E-Commerce and Business", "Digital Payments", "informational", 6.0, False, False, "Consumer digital wallet and peer-to-peer payment platforms.", ["paypal.com", "venmo.com", "cash.app", "wise.com"]),
    (70, "E", "E-Commerce and Business", "Payment Gateway", "informational", 6.0, False, False, "Merchant checkout processors and payment APIs.", ["stripe.com", "adyen.com", "razorpay.com", "checkout.com"]),
    (71, "E", "E-Commerce and Business", "Banking", "informational", 5.0, False, False, "Licensed retail, commercial, and corporate banking institutions.", ["chase.com", "bankofamerica", "hsbc.", "citibank", "banking"]),
    (72, "E", "E-Commerce and Business", "Insurance", "informational", 5.0, False, False, "Health, auto, life, and commercial insurance providers.", ["geico", "allstate", "insurance", "policyholder"]),
    (73, "E", "E-Commerce and Business", "Investment", "informational", 7.0, False, False, "Brokerages, wealth management, and mutual fund portals.", ["fidelity", "vanguard", "schwab", "robinhood", "invest"]),
    (74, "E", "E-Commerce and Business", "Cryptocurrency", "low", 16.0, False, False, "Blockchain explorers, token projects, and crypto information portals.", ["coinbase", "binance", "ethereum", "bitcoin", "crypto"]),
    (75, "E", "E-Commerce and Business", "Digital Wallet", "low", 14.0, False, False, "Web3, hardware, or mobile asset custody wallet services.", ["metamask", "ledger.com", "trezor.io", "wallet"]),
    (76, "E", "E-Commerce and Business", "Trading Platform", "low", 15.0, False, False, "Stock, derivatives, and digital asset trading venues.", ["tradingview", "kraken.com", "etrade", "exchange"]),
    (77, "E", "E-Commerce and Business", "Business Services", "informational", 5.0, False, False, "B2B consulting, accounting, HR, and corporate service providers.", ["salesforce", "hubspot", "consulting", "enterprise"]),
    (78, "E", "E-Commerce and Business", "Customer Support", "informational", 6.0, False, False, "Helpdesks, knowledge bases, and ticketing portals.", ["zendesk", "freshdesk", "support.", "help."]),

    # F. Education and Government (79-89)
    (79, "F", "Education and Government", "Education", "informational", 3.0, False, False, "General educational portals and academic resources.", [".edu", "education", "academy", "khanacademy"]),
    (80, "F", "Education and Government", "Online Learning", "informational", 3.0, False, False, "MOOCs, certification platforms, and e-learning portals.", ["coursera", "udemy", "edx.org", "pluralsight", "elearning"]),
    (81, "F", "Education and Government", "University", "informational", 2.0, False, False, "Accredited colleges, universities, and higher education institutions.", ["mit.edu", "stanford.edu", "harvard.edu", "ox.ac.uk", "university"]),
    (82, "F", "Education and Government", "School", "informational", 2.0, False, False, "K-12 schools, school districts, and student portals.", ["k12", "highschool", "school"]),
    (83, "F", "Education and Government", "Research", "informational", 3.0, False, False, "Scientific journals, preprints, and research laboratories.", ["arxiv.org", "nature.com", "ieee.org", "researchgate", "cern"]),
    (84, "F", "Education and Government", "Digital Library", "informational", 3.0, False, False, "Public archives, digital repositories, and open libraries.", ["archive.org", "gutenberg.org", "worldcat", "library"]),
    (85, "F", "Education and Government", "Government", "informational", 2.0, False, False, "Official national, state, and municipal government portals.", [".gov", ".gov.uk", ".gov.in", "usa.gov", "europa.eu"]),
    (86, "F", "Education and Government", "Public Services", "informational", 3.0, False, False, "Citizen portals, utilities, transit, and civic services.", ["dmv.", "postoffice", "public-service", "municipality"]),
    (87, "F", "Education and Government", "Tax Services", "informational", 4.0, False, False, "Official tax filing and revenue authority websites.", ["irs.gov", "hmrc.gov", "incometax", "tax-filing"]),
    (88, "F", "Education and Government", "Legal Services", "informational", 4.0, False, False, "Law firms, court records, and statutory databases.", ["law.", "courts.", "findlaw", "lexisnexis", "legal"]),
    (89, "F", "Education and Government", "Public Administration", "informational", 3.0, False, False, "Public policy agencies, regulatory bodies, and civil registries.", ["regulator", "ministry", "public-admin"]),

    # G. Healthcare (90-96)
    (90, "G", "Healthcare", "Healthcare", "informational", 4.0, False, False, "Healthcare networks, clinics, and patient portals.", ["health", "clinic", "patient-portal"]),
    (91, "G", "Healthcare", "Hospital", "informational", 3.0, False, False, "Hospital systems and emergency medical centers.", ["mayoclinic", "clevelandclinic", "hospital", "johns-hopkins"]),
    (92, "G", "Healthcare", "Medical Information", "informational", 4.0, False, False, "Clinical references, symptom checkers, and medical encyclopedias.", ["webmd", "medlineplus", "nih.gov", "who.int", "cdc.gov"]),
    (93, "G", "Healthcare", "Pharmacy", "low", 10.0, False, False, "Licensed retail and mail-order prescription pharmacies.", ["cvs.com", "walgreens", "pharmacy", "rx"]),
    (94, "G", "Healthcare", "Telemedicine", "informational", 5.0, False, False, "Virtual doctor consultations and telehealth platforms.", ["teladoc", "telehealth", "telemedicine", "doctorondemand"]),
    (95, "G", "Healthcare", "Mental Wellness", "informational", 4.0, False, False, "Counseling, therapy, and mental health support resources.", ["betterhelp", "headspace", "mental-health", "therapy"]),
    (96, "G", "Healthcare", "Medical Research", "informational", 3.0, False, False, "Clinical trials, biomedical databases, and pharmacology research.", ["pubmed", "clinicaltrials.gov", "nejm.org", "thelancet"]),

    # H. Technology and Infrastructure (97-110)
    (97, "H", "Technology and Infrastructure", "Technology", "informational", 4.0, False, False, "General technology companies, hardware vendors, and tech ecosystems.", ["apple.com", "microsoft.com", "google.com", "ibm.com", "tech"]),
    (98, "H", "Technology and Infrastructure", "Software", "informational", 5.0, False, False, "Commercial and enterprise software publishers.", ["adobe.com", "jetbrains.com", "atlassian.com", "software"]),
    (99, "H", "Technology and Infrastructure", "SaaS", "informational", 5.0, False, False, "Cloud-hosted software-as-a-service applications.", ["notion.so", "figma.com", "asana.com", "vercel.com", "saas"]),
    (100, "H", "Technology and Infrastructure", "Cloud Computing", "informational", 6.0, False, False, "IaaS/PaaS cloud providers and serverless compute platforms.", ["aws.amazon.com", "cloud.google.com", "azure.microsoft.com", "digitalocean"]),
    (101, "H", "Technology and Infrastructure", "Cloud Storage", "low", 12.0, False, False, "Object storage, enterprise drive sync, and cloud backup platforms.", ["dropbox.com", "box.com", "drive.google.com", "s3.amazonaws"]),
    (102, "H", "Technology and Infrastructure", "Web Hosting", "low", 12.0, False, False, "Shared hosting, VPS providers, and static site platforms.", ["godaddy", "hostinger", "netlify", "bluehost", "hosting"]),
    (103, "H", "Technology and Infrastructure", "Domain Registrar", "informational", 6.0, False, False, "ICANN-accredited domain name registration and management portals.", ["namecheap", "nic.", "porkbun", "registrar", "whois"]),
    (104, "H", "Technology and Infrastructure", "DNS Services", "informational", 5.0, False, False, "Authoritative DNS, recursive resolvers, and DNS routing platforms.", ["dns.google", "1.1.1.1", "quad9.net", "route53", "dns"]),
    (105, "H", "Technology and Infrastructure", "VPN Services", "low", 18.0, False, False, "Virtual private network providers and encrypted tunnel gateways.", ["nordvpn", "expressvpn", "mullvad", "protonvpn", "vpn"]),
    (106, "H", "Technology and Infrastructure", "Proxy Services", "medium", 32.0, False, False, "Web anonymizers, open proxies, and traffic relay endpoints.", ["webproxy", "socks5", "hide.me", "proxysite", "proxy"]),
    (107, "H", "Technology and Infrastructure", "Developer Tools", "informational", 4.0, False, False, "Source code repositories, package registries, and CI/CD platforms.", ["github.com", "gitlab.com", "npmjs.com", "pypi.org", "stackoverflow"]),
    (108, "H", "Technology and Infrastructure", "API Services", "informational", 6.0, False, False, "REST, GraphQL, and developer API endpoints.", ["api.", "graphql", "swagger", "openapi", "postman"]),
    (109, "H", "Technology and Infrastructure", "Cybersecurity", "informational", 4.0, False, False, "Threat intelligence platforms, CERTs, and security vendors.", ["virustotal", "cisa.gov", "nist.gov", "crowdstrike", "cloudflare", "talos"]),
    (110, "H", "Technology and Infrastructure", "Open Source", "informational", 3.0, False, False, "Open-source foundations, Linux distributions, and community projects.", ["apache.org", "mozilla.org", "linux.org", "python.org", "opensource"]),

    # I. Media and Entertainment (111-122)
    (111, "I", "Media and Entertainment", "News", "informational", 4.0, False, False, "National and international news outlets and breaking reporting.", ["reuters.com", "apnews.com", "bbc.com", "cnn.com", "nytimes.com", "news"]),
    (112, "I", "Media and Entertainment", "Journalism", "informational", 4.0, False, False, "Investigative reporting, magazines, and editorial publications.", ["theguardian", "economist", "propublica", "journalism"]),
    (113, "I", "Media and Entertainment", "Video Streaming", "informational", 6.0, False, False, "On-demand video streaming and live broadcast platforms.", ["youtube.com", "netflix.com", "twitch.tv", "vimeo.com", "hulu.com"]),
    (114, "I", "Media and Entertainment", "Music Streaming", "informational", 5.0, False, False, "Digital audio streaming, podcasts, and music catalogs.", ["spotify.com", "music.apple", "soundcloud.com", "bandcamp.com"]),
    (115, "I", "Media and Entertainment", "Online Gaming", "informational", 8.0, False, False, "Browser games, multiplayer portals, and gaming communities.", ["roblox.com", "minecraft.net", "ign.com", "twitch", "gaming"]),
    (116, "I", "Media and Entertainment", "Game Distribution", "informational", 6.0, False, False, "Digital game storefronts and launcher ecosystems.", ["steampowered.com", "epicgames.com", "gog.com", "itch.io"]),
    (117, "I", "Media and Entertainment", "Digital Entertainment", "informational", 6.0, False, False, "Comics, pop culture, and interactive media entertainment.", ["imdb.com", "fandom.com", "entertainment"]),
    (118, "I", "Media and Entertainment", "Movies", "informational", 7.0, False, False, "Cinema databases, ticketing, and film studios.", ["rottentomatoes", "letterboxd", "fandango", "movies"]),
    (119, "I", "Media and Entertainment", "Television", "informational", 5.0, False, False, "Broadcast networks, streaming TV guides, and series hubs.", ["hbo", "paramount", "peacocktv", "tvguide"]),
    (120, "I", "Media and Entertainment", "Sports", "informational", 5.0, False, False, "Sports leagues, live scores, and athletics coverage.", ["espn.com", "nba.com", "fifa.com", "uefa.com", "sports"]),
    (121, "I", "Media and Entertainment", "Photography", "informational", 4.0, False, False, "Photo galleries, stock photography, and camera communities.", ["unsplash.com", "flickr.com", "500px.com", "photography"]),
    (122, "I", "Media and Entertainment", "Digital Art", "informational", 5.0, False, False, "Illustration showcases, 3D assets, and design portfolios.", ["behance.net", "dribbble.com", "deviantart.com", "artstation"]),

    # J. Downloads and Content Distribution (123-130)
    (123, "J", "Downloads and Content Distribution", "File Downloads", "low", 20.0, False, False, "Direct binary, archive, or file distribution endpoints.", ["/download", ".zip", ".tar.gz", "files."]),
    (124, "J", "Downloads and Content Distribution", "Software Downloads", "low", 16.0, False, False, "Installers, SDK packages, and software mirrors.", ["sourceforge.net", "chocolatey.org", "brew.sh", "releases"]),
    (125, "J", "Downloads and Content Distribution", "Document Sharing", "low", 12.0, False, False, "PDF repositories, slide decks, and collaborative document viewers.", ["scribd.com", "slideshare", "docsend", "issuu.com"]),
    (126, "J", "Downloads and Content Distribution", "Torrent", "medium", 45.0, False, True, "BitTorrent trackers, magnet indexers, and torrent portals.", ["torrent", "thepiratebay", "1337x", "magnet:?"]),
    (127, "J", "Downloads and Content Distribution", "Peer-to-Peer", "medium", 35.0, False, True, "Decentralized P2P file exchange networks and nodes.", ["p2p", "ipfs.io", "ed2k", "tracker"]),
    (128, "J", "Downloads and Content Distribution", "Digital Publications", "informational", 5.0, False, False, "E-books, whitepapers, and digital periodicals.", ["oreilly.com", "kindle", "ebook", "whitepaper"]),
    (129, "J", "Downloads and Content Distribution", "Image Hosting", "low", 12.0, False, False, "Direct image uploaders and CDN picture hosts.", ["imgur.com", "imgbb.com", "postimg", "gyazo.com"]),
    (130, "J", "Downloads and Content Distribution", "Video Hosting", "low", 10.0, False, False, "Video upload repositories and embed CDNs.", ["dailymotion.com", "streamable.com", "loom.com"]),

    # K. Travel and Lifestyle (131-141)
    (131, "K", "Travel and Lifestyle", "Travel", "informational", 5.0, False, False, "Trip planners, travel guides, and tourism portals.", ["tripadvisor.com", "expedia.com", "kayak.com", "lonelyplanet"]),
    (132, "K", "Travel and Lifestyle", "Airlines", "informational", 4.0, False, False, "Commercial airline booking and flight status portals.", ["delta.com", "united.com", "lufthansa", "emirates", "airlines"]),
    (133, "K", "Travel and Lifestyle", "Hotels", "informational", 5.0, False, False, "Hotel chains and hospitality reservation portals.", ["marriott.com", "hilton.com", "hyatt.com", "hotels.com"]),
    (134, "K", "Travel and Lifestyle", "Accommodation", "informational", 5.0, False, False, "Vacation rentals, hostels, and lodging marketplaces.", ["airbnb.com", "booking.com", "vrbo.com", "hostelworld"]),
    (135, "K", "Travel and Lifestyle", "Transportation", "informational", 4.0, False, False, "Ride-hailing, rail, transit, and logistics tracking.", ["uber.com", "lyft.com", "amtrak", "fedex.com", "ups.com"]),
    (136, "K", "Travel and Lifestyle", "Food Delivery", "informational", 5.0, False, False, "On-demand meal delivery and grocery couriers.", ["doordash.com", "ubereats.com", "grubhub.com", "deliveroo"]),
    (137, "K", "Travel and Lifestyle", "Restaurant Services", "informational", 4.0, False, False, "Restaurant reservations, menus, and dining reviews.", ["opentable.com", "yelp.com", "zomato.com", "restaurant"]),
    (138, "K", "Travel and Lifestyle", "Real Estate", "informational", 5.0, False, False, "Property listings, rentals, and mortgage portals.", ["zillow.com", "realtor.com", "redfin.com", "rightmove"]),
    (139, "K", "Travel and Lifestyle", "Automotive", "informational", 5.0, False, False, "Vehicle manufacturers, dealerships, and auto reviews.", ["tesla.com", "ford.com", "toyota.com", "autotrader", "carfax"]),
    (140, "K", "Travel and Lifestyle", "Employment", "informational", 5.0, False, False, "Job boards, recruiting portals, and career platforms.", ["indeed.com", "glassdoor.com", "monster.com", "careers"]),
    (141, "K", "Travel and Lifestyle", "Shopping Services", "informational", 6.0, False, False, "Price comparison, coupons, and consumer shopping utilities.", ["rakuten.com", "honey", "retailmenot", "coupons"]),

    # L. Additional Categories (142-150)
    (142, "L", "Additional Categories", "Personal Websites", "informational", 8.0, False, False, "Personal homepages, CVs, and individual web spaces.", ["about.me", "personal", "homepage"]),
    (143, "L", "Additional Categories", "Portfolio", "informational", 5.0, False, False, "Creative or engineering work showcase websites.", ["portfolio", "read.cv", "carrd.co"]),
    (144, "L", "Additional Categories", "Nonprofit Organizations", "informational", 3.0, False, False, "Registered charities, NGOs, and civic foundations.", [".org", "redcross", "unicef", "wikipedia.org", "nonprofit"]),
    (145, "L", "Additional Categories", "Religious Organizations", "informational", 4.0, False, False, "Houses of worship, faith communities, and religious charities.", ["church", "mosque", "synagogue", "temple", "vatican.va"]),
    (146, "L", "Additional Categories", "Community Services", "informational", 4.0, False, False, "Local civic centers, shelters, and neighborhood initiatives.", ["ymca", "rotary", "community-center"]),
    (147, "L", "Additional Categories", "Productivity Tools", "informational", 4.0, False, False, "Task managers, calendars, notes, and office collaboration suites.", ["trello.com", "slack", "todoist", "calendly.com", "workspace"]),
    (148, "L", "Additional Categories", "Search Engines", "informational", 3.0, False, False, "Web search portals and discovery indexes.", ["duckduckgo.com", "bing.com", "search.yahoo", "kagi.com"]),
    (149, "L", "Additional Categories", "Web Directories", "informational", 6.0, False, False, "Curated link directories and topic catalogs.", ["directory", "curlie.org", "yellowpages"]),
    (150, "L", "Additional Categories", "Unknown or Unclassified", "low", 25.0, False, False, "Insufficient verified evidence to assign a confident domain or content classification.", []),
]


def seed_categories(db: Session) -> int:
    existing_ids = {row[0] for row in db.query(CategoryDefinition.id).all()}
    inserted = 0
    for item in CATEGORIES_150:
        cat_id, g_code, g_name, name, severity, risk_weight, is_threat, is_restricted, desc, keywords = item
        if cat_id in existing_ids:
            continue
        db.add(
            CategoryDefinition(
                id=cat_id,
                slug=_slug(name),
                name=name,
                group_code=g_code,
                group_name=g_name,
                description=desc,
                severity=severity,
                risk_weight=risk_weight,
                is_threat=is_threat,
                is_restricted=is_restricted,
                is_active=True,
                keywords=keywords,
            )
        )
        inserted += 1
    if inserted:
        db.commit()
    return inserted
