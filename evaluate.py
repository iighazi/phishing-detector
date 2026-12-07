from scorer import score_url

THRESHOLD = 30  # من هذا الرقم وفوق نعتبر الرابط خطر

# روابط سليمة (نعرف إنها سليمة)
LEGIT = [
    "https://www.google.com",
    "https://www.wikipedia.org",
    "https://github.com/anthropics",
    "https://www.amazon.com/dp/B08N5WRWNW",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://accounts.google.com/signin",
    "https://www.microsoft.com/en-us/security",
    "https://www.moe.gov.sa",
    "https://www.bbc.com/news",
    "https://stackoverflow.com/questions/11227809",
    "https://www.linkedin.com/login",
    "https://mail.google.com/mail/u/0/#inbox",
    "https://www.apple.com/support",
    "https://docs.python.org/3/library/ssl.html",
    "http://neverssl.com",
]

# روابط احتيالية (أمثلة مصنوعة للاختبار، مو مواقع حقيقية)
PHISHING = [
    "http://192.168.0.1/paypal/login/verify",
    "http://secure-paypal-login.example.tk/update?user=1",
    "http://bit.ly/3xYz",
    "http://login-verify-account-update.xyz/signin",
    "http://www.google.com@evil-site.top/login",
    "http://203.0.113.45:8080/bank/login",
    "http://mybank-secure-login.tk/verify",
    "http://secure.account.update.verify.example-login.com/signin",
    "http://free-gift-card-winner.xyz/claim?id=99182736455",
    "http://cutt.ly/abc123",
    "https://login-secure-wallet.ga/verify/password",
    "http://tinyurl.com/update-account",
    "http://www.example.com//login//verify//account",
    "http://paypal.com.account-verify.ml/signin",
    "http://197.51.223.10/secure/login.php?user=a&pass=b",
]


def evaluate():
    tp = tn = fp = fn = 0
    errors = []

    for url in LEGIT:
        s = score_url(url)["score"]
        if s >= THRESHOLD:
            fp += 1
            errors.append(("FALSE ALARM", s, url))
        else:
            tn += 1

    for url in PHISHING:
        s = score_url(url)["score"]
        if s >= THRESHOLD:
            tp += 1
        else:
            fn += 1
            errors.append(("MISSED", s, url))

    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total
    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0

    print(f"Total links:      {total}")
    print(f"Correct:          {tp + tn}")
    print(f"False alarms:     {fp}")
    print(f"Missed phishing:  {fn}")
    print(f"Accuracy:         {accuracy:.0%}")
    print(f"Precision:        {precision:.0%}")
    print(f"Recall:           {recall:.0%}")

    if errors:
        print("\nMistakes:")
        for kind, s, url in errors:
            print(f"  [{kind}] score={s}  {url}")


if __name__ == "__main__":
    evaluate()