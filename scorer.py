from features import extract_features


def score_url(url, deep=False):
    f = extract_features(url)
    score = 0
    reasons = []

    def add(points, reason):
        nonlocal score
        score += points
        reasons.append({"points": points, "reason": reason})

    # ---- فحص شكل الرابط (سريع، بدون إنترنت) ----
    if f["has_ip"]:
        add(25, "الرابط يستخدم عنوان IP بدل اسم نطاق")
    if f["at_symbol"]:
        add(20, "الرابط يحتوي رمز @ (يُستخدم لإخفاء الوجهة الحقيقية)")
    if f["suspicious_tld"]:
        add(20, "امتداد النطاق شائع في المواقع الاحتيالية")
    if f["is_shortener"]:
        add(20, "رابط مختصر يخفي الوجهة الحقيقية")
    if f["subdomain_count"] >= 3:
        add(15, "عدد كبير من النطاقات الفرعية")
    if f["suspicious_word_count"]:
        points = min(f["suspicious_word_count"] * 7, 21)
        add(points, f"يحتوي {f['suspicious_word_count']} كلمات مشبوهة (login, verify, ...)")
    if not f["uses_https"]:
        add(10, "الاتصال غير مشفّر (HTTP)")
    if f["url_length"] > 75:
        add(10, "الرابط طويل بشكل غير معتاد")
    if f["hyphen_count"] >= 2:
        add(10, "عدد كبير من الشرطات في اسم النطاق")
    if f["double_slash_in_path"]:
        add(10, "علامة // داخل مسار الرابط")
    if f["has_port"]:
        add(5, "الرابط يحدد رقم منفذ (port) غير معتاد")
    if f["digit_count"] > 10:
        add(5, "عدد كبير من الأرقام في الرابط")

    # ---- فحص الموقع الحقيقي (أبطأ، يحتاج إنترنت) ----
    if deep:
        from domain_check import check_domain

        d = check_domain(url)
        if d.get("blocked"):
            add(0, "تم تخطي الفحص العميق: العنوان داخلي أو غير مسموح")
            d = {"age_days": 99999, "ssl": {"valid": True, "days_left": 999, "error": None}}
        age = d["age_days"]
        if age is None:
            add(5, "ما قدرنا نعرف عمر النطاق")
        elif age < 30:
            add(25, f"النطاق مسجّل قبل {age} يوم فقط")
        elif age < 180:
            add(10, f"النطاق جديد نسبياً ({age} يوم)")

        s = d["ssl"]
        if s["valid"] is False:
            add(30, f"شهادة SSL غير صالحة ({s['error']})")
        elif s["valid"] is None:
            add(10, "ما قدرنا نفحص شهادة SSL (الموقع ما يدعم HTTPS أو لا يستجيب)")
        elif s["days_left"] is not None and s["days_left"] < 7:
            add(10, f"شهادة SSL تنتهي بعد {s['days_left']} أيام")

    score = min(score, 100)
    if score >= 60:
        label = "احتيالي"
    elif score >= 30:
        label = "مشبوه"
    else:
        label = "آمن"

    return {"url": url, "score": score, "label": label, "reasons": reasons}


if __name__ == "__main__":
    tests = [
        "https://www.google.com",
        "http://192.168.1.1/login/verify-account",
        "http://secure-paypal-login.example.tk/update?user=1&id=22",
    ]
    for t in tests:
        r = score_url(t)
        print(f"{r['url']}\n  {r['score']}/100 - {r['label']}")
        for x in r["reasons"]:
            print(f"   +{x['points']} {x['reason']}")
        print()