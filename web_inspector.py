"""
Web Source Inspector

Bir web sayfasının HTML kaynak kodunu analiz eden
eğitim amaçlı bir Python güvenlik aracıdır.

Özellikler:
- Sayfa başlığını alma
- HTTP durum kodunu gösterme
- HTML yorumlarını bulma
- Formları analiz etme
- Hidden input alanlarını bulma
- JavaScript dosyalarını listeleme
- Linkleri ve resimleri çıkarma
- Hassas anahtar kelimeleri arama
- Login formu tespit etme
- HTTPS kontrolü
- Rapor dosyası oluşturma

Bu araç yalnızca size ait veya inceleme izniniz bulunan
web sitelerinde kullanılmalıdır.
"""

from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup, Comment


# HTTP isteğinin en fazla kaç saniye bekleneceğini belirler.
REQUEST_TIMEOUT = 10


# Kaynak kodda aranacak hassas kelimeler.
SENSITIVE_KEYWORDS = [
    "password",
    "passwd",
    "pwd",
    "token",
    "secret",
    "api_key",
    "apikey",
    "admin",
    "credential",
]


def normalize_url(url):
    """
    Kullanıcının girdiği URL'de protokol yoksa
    varsayılan olarak https:// ekler.
    """

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    return url


def fetch_page(url):
    """
    Belirtilen web adresine HTTP GET isteği gönderir.

    Başarılı olursa response nesnesini döndürür.
    """

    headers = {
        "User-Agent": (
            "Mozilla/5.0 WebSourceInspector/1.0 "
            "(Educational Security Tool)"
        )
    }

    response = requests.get(
        url,
        headers=headers,
        timeout=REQUEST_TIMEOUT,
        allow_redirects=True,
    )

    # 400 veya 500 seviyesindeki HTTP hatalarında
    # requests kütüphanesinin hata oluşturmasını sağlar.
    response.raise_for_status()

    # Türkçe karakterlerin doğru görüntülenmesi için
    # sayfanın muhtemel karakter kodlamasını kullanır.
    response.encoding = response.apparent_encoding

    return response


def parse_html(html):
    """
    Ham HTML metnini BeautifulSoup nesnesine dönüştürür.
    """

    return BeautifulSoup(html, "html.parser")


def get_title(soup):
    """
    Sayfanın title etiketindeki başlığı döndürür.
    """

    if soup.title and soup.title.string:
        return soup.title.string.strip()

    return "Başlık bulunamadı"


def get_comments(soup):
    """
    HTML kaynak kodundaki tüm yorum satırlarını bulur.
    """

    return soup.find_all(
        string=lambda text: isinstance(text, Comment)
    )


def get_forms(soup):
    """
    Sayfadaki tüm form etiketlerini döndürür.
    """

    return soup.find_all("form")


def get_hidden_inputs(soup):
    """
    Sayfadaki type='hidden' input alanlarını bulur.
    """

    return soup.find_all(
        "input",
        attrs={"type": "hidden"},
    )


def get_javascript_files(soup, base_url):
    """
    Haricî JavaScript dosyalarının adreslerini bulur.
    """

    javascript_files = []

    for script in soup.find_all("script", src=True):
        script_url = urljoin(base_url, script.get("src"))
        javascript_files.append(script_url)

    return javascript_files


def get_links(soup, base_url):
    """
    Sayfadaki tüm bağlantıları bulur.
    Göreceli yolları tam URL haline getirir.
    """

    links = []

    for link in soup.find_all("a", href=True):
        full_url = urljoin(base_url, link.get("href"))
        links.append(full_url)

    return links


def get_images(soup, base_url):
    """
    Sayfadaki tüm resim dosyalarının adreslerini bulur.
    """

    images = []

    for image in soup.find_all("img", src=True):
        image_url = urljoin(base_url, image.get("src"))
        images.append(image_url)

    return images


def find_sensitive_keywords(html):
    """
    HTML kaynak kodunda hassas olabilecek kelimeleri arar.

    Bu fonksiyon bir güvenlik açığını kesin olarak tespit etmez.
    Yalnızca manuel inceleme gerektiren kelimeleri işaretler.
    """

    found_keywords = []
    lowercase_html = html.lower()

    for keyword in SENSITIVE_KEYWORDS:
        if keyword.lower() in lowercase_html:
            found_keywords.append(keyword)

    return found_keywords


def detect_login_form(forms):
    """
    Formlarda password türünde input bulunup bulunmadığını kontrol eder.

    Password input varsa olası bir login formu olduğu kabul edilir.
    """

    for form in forms:
        password_input = form.find(
            "input",
            attrs={"type": "password"},
        )

        if password_input:
            return True

    return False


def check_https(url):
    """
    Adresin HTTPS protokolü kullanıp kullanmadığını kontrol eder.
    """

    parsed_url = urlparse(url)

    return parsed_url.scheme.lower() == "https"


def remove_duplicates(items):
    """
    Listedeki tekrar eden değerleri sıralarını bozmadan kaldırır.
    """

    return list(dict.fromkeys(items))


def build_report(
    final_url,
    status_code,
    title,
    comments,
    forms,
    hidden_inputs,
    javascript_files,
    links,
    images,
    sensitive_keywords,
    login_form_detected,
    uses_https,
):
    """
    Analiz sonuçlarından okunabilir bir metin raporu oluşturur.
    """

    report_lines = []

    report_lines.append("=== WEB SOURCE INSPECTOR RAPORU ===")
    report_lines.append("")

    report_lines.append(f"URL: {final_url}")
    report_lines.append(f"HTTP durum kodu: {status_code}")
    report_lines.append(f"Sayfa başlığı: {title}")
    report_lines.append(
        f"HTTPS kullanımı: {'Evet' if uses_https else 'Hayır'}"
    )
    report_lines.append(
        "Login formu tespit edildi: "
        f"{'Evet' if login_form_detected else 'Hayır'}"
    )

    report_lines.append("")
    report_lines.append("HTML yorumları:")

    if comments:
        for comment in comments:
            cleaned_comment = comment.strip()
            report_lines.append(f"- {cleaned_comment}")
    else:
        report_lines.append("- HTML yorumu bulunamadı.")

    report_lines.append("")
    report_lines.append("Formlar:")

    if forms:
        for form_number, form in enumerate(forms, start=1):
            method = form.get("method", "GET").upper()
            action = form.get("action", "Belirtilmemiş")

            report_lines.append(
                f"- Form {form_number} | "
                f"Method: {method} | "
                f"Action: {action}"
            )
    else:
        report_lines.append("- Form bulunamadı.")

    report_lines.append("")
    report_lines.append("Hidden input alanları:")

    if hidden_inputs:
        for hidden_input in hidden_inputs:
            name = hidden_input.get("name", "Belirtilmemiş")
            value = hidden_input.get("value", "Belirtilmemiş")

            report_lines.append(
                f"- Name: {name} | Value: {value}"
            )
    else:
        report_lines.append("- Hidden input bulunamadı.")

    report_lines.append("")
    report_lines.append("JavaScript dosyaları:")

    if javascript_files:
        for javascript_file in javascript_files:
            report_lines.append(f"- {javascript_file}")
    else:
        report_lines.append("- Haricî JavaScript dosyası bulunamadı.")

    report_lines.append("")
    report_lines.append("Bağlantılar:")

    if links:
        for link in links:
            report_lines.append(f"- {link}")
    else:
        report_lines.append("- Bağlantı bulunamadı.")

    report_lines.append("")
    report_lines.append("Resimler:")

    if images:
        for image in images:
            report_lines.append(f"- {image}")
    else:
        report_lines.append("- Resim bulunamadı.")

    report_lines.append("")
    report_lines.append("Hassas olabilecek anahtar kelimeler:")

    if sensitive_keywords:
        for keyword in sensitive_keywords:
            report_lines.append(f"- {keyword}")
    else:
        report_lines.append("- Hassas anahtar kelime bulunamadı.")

    report_lines.append("")
    report_lines.append(
        "Not: Bulunan değerler tek başına güvenlik açığı "
        "olduğu anlamına gelmez. Manuel olarak doğrulanmalıdır."
    )

    return "\n".join(report_lines)


def save_report(report, filename="report.txt"):
    """
    Oluşturulan raporu UTF-8 formatında dosyaya kaydeder.
    """

    with open(filename, "w", encoding="utf-8") as report_file:
        report_file.write(report)


def main():
    """
    Programın ana çalışma akışını yönetir.
    """

    raw_url = input("İncelenecek web adresini girin: ").strip()
    url = normalize_url(raw_url)

    try:
        # Web sayfasına HTTP isteği gönderilir.
        response = fetch_page(url)

        # Gelen HTML kaynak kodu ayrıştırılır.
        soup = parse_html(response.text)

        # Sayfanın temel bilgileri alınır.
        title = get_title(soup)
        comments = get_comments(soup)
        forms = get_forms(soup)
        hidden_inputs = get_hidden_inputs(soup)

        # Sayfadaki kaynak dosyaları ve bağlantılar bulunur.
        javascript_files = get_javascript_files(
            soup,
            str(response.url),
        )
        links = get_links(
            soup,
            str(response.url),
        )
        images = get_images(
            soup,
            str(response.url),
        )

        # Tekrar eden sonuçlar temizlenir.
        javascript_files = remove_duplicates(javascript_files)
        links = remove_duplicates(links)
        images = remove_duplicates(images)

        # Kaynak kodda hassas kelimeler aranır.
        sensitive_keywords = find_sensitive_keywords(
            response.text
        )

        # Login formu ve HTTPS kullanımı kontrol edilir.
        login_form_detected = detect_login_form(forms)
        uses_https = check_https(str(response.url))

        # Rapor hazırlanır.
        report = build_report(
            final_url=str(response.url),
            status_code=response.status_code,
            title=title,
            comments=comments,
            forms=forms,
            hidden_inputs=hidden_inputs,
            javascript_files=javascript_files,
            links=links,
            images=images,
            sensitive_keywords=sensitive_keywords,
            login_form_detected=login_form_detected,
            uses_https=uses_https,
        )

        # Rapor terminalde gösterilir.
        print()
        print(report)

        # Rapor report.txt dosyasına kaydedilir.
        save_report(report)

        print()
        print("Rapor report.txt dosyasına kaydedildi.")

    except requests.exceptions.Timeout:
        print("Hata: Sunucu zamanında cevap vermedi.")

    except requests.exceptions.ConnectionError:
        print("Hata: Web sitesine bağlantı kurulamadı.")

    except requests.exceptions.HTTPError as error:
        print(f"HTTP hatası oluştu: {error}")

    except requests.exceptions.RequestException as error:
        print(f"İstek sırasında hata oluştu: {error}")

    except KeyboardInterrupt:
        print("\nİşlem kullanıcı tarafından durduruldu.")


# Dosya doğrudan çalıştırıldığında main fonksiyonunu başlatır.
if __name__ == "__main__":
    main()