//! Deterministic in-memory mock corpus for the first Toloo milestone.
//!
//! The corpus contains 150 rooms across 30 languages. Every language has four
//! native-only rooms and one mixed-language global lounge. Generation is fully
//! deterministic (SplitMix64 seeded per room), so tests and screenshots see the
//! same conversations on every run.

use gpui_kit::SharedString;

use crate::client::bidi::{Direction, first_strong_direction};

/// Number of languages in the mock corpus.
pub const LANGUAGE_COUNT: usize = 30;
/// Rooms generated per language (four native + one mixed).
pub const ROOMS_PER_LANGUAGE: usize = 5;
/// Total rooms in the mock corpus.
pub const ROOM_COUNT: usize = LANGUAGE_COUNT * ROOMS_PER_LANGUAGE;

const EMOJIS: [&str; 10] = ["🚀", "✨", "🌍", "✅", "🔥", "💬", "🌙", "🎉", "🧠", "☕"];

const MIXED_LINES: [&str; 12] = [
    "Hello everyone 👋 — سلام به همه!",
    "Bienvenue à tous — 欢迎加入!",
    "Good morning — صبح بخیر — おはようございます",
    "Toloo 2.0 — Привет мир — مرحبا بالعالم",
    "¡Hola equipo! مرحبا بالفريق",
    "Bom dia — 早上好 — शुभ प्रभात",
    "こんにちは — Bonjour — सुप्रभात",
    "Merhaba — 안녕하세요 — Welcome!",
    "Olá pessoal — שלום לכולם",
    "Ciao a tutti — नमस्ते सबको",
    "Xin chào — สวัสดี — Grüß Gott",
    "Dobrý den — Γεια σας — สวัสดีครับ",
];

const MIXED_POS4: &str = "Toloo 2.0 — سلام دنیا — welcome 🌍";

const MIXED_NAMES: [&str; 12] = [
    "Maya",
    "سارا",
    "小明",
    "أحمد",
    "Camille",
    "Luca",
    "Анна",
    "ゆうき",
    "지우",
    "Priya",
    "דנה",
    "Amina",
];

struct LanguagePack {
    code: &'static str,
    name: &'static str,
    rtl: bool,
    you: &'static str,
    titles: [&'static str; 4],
    lines: &'static [&'static str],
    names: &'static [&'static str],
}

const PACKS: [LanguagePack; LANGUAGE_COUNT] = [
    LanguagePack {
        code: "en",
        name: "English",
        rtl: false,
        you: "You",
        titles: [
            "Design Systems",
            "Weekend Hikers",
            "Rust Learners",
            "Product Feedback",
        ],
        lines: &[
            "The new build feels much faster already.",
            "Can someone share the notes from today's sync?",
            "I pushed a small fix to the sidebar layout.",
            "Let's review the release checklist before Friday.",
            "Great work on the landing page, it reads clearly.",
            "I'll be offline for an hour, back soon.",
            "Does the onboarding flow still need a rewrite?",
            "Thanks everyone for the quick feedback.",
        ],
        names: &["Maya", "Liam", "Ava", "Noah", "Sofia", "Ethan"],
    },
    LanguagePack {
        code: "fa",
        name: "Persian",
        rtl: true,
        you: "شما",
        titles: ["گفتگوی آزاد", "تیم طراحی", "خبرهای فناوری", "کتاب و مطالعه"],
        lines: &[
            "سلام، حال همه چطور است؟",
            "امروز هوا خیلی خوب شده.",
            "نسخه جدید برنامه آماده تست است.",
            "لطفاً نظرتان را در گروه بنویسید.",
            "من تا فردا صبح در دسترس نیستم.",
            "این تغییر ظاهر صفحه خیلی بهتر شده.",
            "جلسه بعدی ساعت ده برگزار می‌شود.",
            "ممنون از همه دوستان بابت پیگیری.",
        ],
        names: &["سارا", "امیر", "نگار", "رضا", "مریم", "علی"],
    },
    LanguagePack {
        code: "zh",
        name: "Chinese",
        rtl: false,
        you: "你",
        titles: ["技术交流", "周末出游", "设计讨论", "每日分享"],
        lines: &[
            "今天的更新已经发布。",
            "这个页面的加载速度很快。",
            "大家下午三点有时间开会吗？",
            "我把文档整理好发到群里了。",
            "谢谢大家的建议。",
            "明天下雨记得带伞。",
            "这个颜色搭配看起来很舒服。",
            "欢迎新加入的小伙伴。",
        ],
        names: &["小明", "小红", "阿杰", "小雨", "老王", "婷婷"],
    },
    LanguagePack {
        code: "ar",
        name: "Arabic",
        rtl: true,
        you: "أنت",
        titles: [
            "الدردشة العامة",
            "فريق التصميم",
            "أخبار التقنية",
            "قراءة ومكتبة",
        ],
        lines: &[
            "مرحباً بالجميع، كيف حالكم؟",
            "الطقس اليوم جميل جداً.",
            "النسخة الجديدة جاهزة للاختبار.",
            "من فضلكم اكتبوا ملاحظاتكم هنا.",
            "سأكون غير متوفر حتى الصباح.",
            "هذا التغيير جعل الواجهة أوضح.",
            "الاجتماع القادم الساعة العاشرة.",
            "شكراً لكم جميعاً على المتابعة.",
        ],
        names: &["أحمد", "ليلى", "خالد", "نورة", "سامي", "هدى"],
    },
    LanguagePack {
        code: "fr",
        name: "French",
        rtl: false,
        you: "Vous",
        titles: [
            "Discussion générale",
            "Équipe produit",
            "Tech et actualités",
            "Lecture du week-end",
        ],
        lines: &[
            "La nouvelle version est nettement plus rapide.",
            "Quelqu'un a les notes de la réunion ?",
            "J'ai corrigé un petit problème dans la barre latérale.",
            "On relit la liste des tâches avant vendredi ?",
            "Beau travail sur la page d'accueil.",
            "Je serai absent pendant une heure.",
            "Le texte est-il assez lisible comme ça ?",
            "Merci à tous pour vos retours.",
        ],
        names: &["Camille", "Louis", "Chloé", "Hugo", "Léa", "Nathan"],
    },
    LanguagePack {
        code: "es",
        name: "Spanish",
        rtl: false,
        you: "Tú",
        titles: [
            "Charla general",
            "Equipo de diseño",
            "Noticias tecnológicas",
            "Club de lectura",
        ],
        lines: &[
            "La nueva versión se siente más rápida.",
            "¿Alguien tiene las notas de la reunión?",
            "Subí un arreglo pequeño a la barra lateral.",
            "Revisemos la lista antes del viernes.",
            "Gran trabajo en la página de inicio.",
            "Estaré desconectado una hora.",
            "¿El texto se ve bien en pantallas pequeñas?",
            "Gracias a todos por la ayuda.",
        ],
        names: &["Lucía", "Mateo", "Valeria", "Diego", "Paula", "Javier"],
    },
    LanguagePack {
        code: "de",
        name: "German",
        rtl: false,
        you: "Du",
        titles: [
            "Allgemeiner Austausch",
            "Design-Team",
            "Technik und News",
            "Wochenendlektüre",
        ],
        lines: &[
            "Der neue Build fühlt sich deutlich schneller an.",
            "Hat jemand die Notizen vom Meeting?",
            "Ich habe einen kleinen Fehler in der Seitenleiste behoben.",
            "Gehen wir die Liste vor Freitag noch durch?",
            "Die Startseite liest sich jetzt sehr klar.",
            "Ich bin für eine Stunde offline.",
            "Ist die Schriftgröße so in Ordnung?",
            "Danke euch allen für das schnelle Feedback.",
        ],
        names: &["Anna", "Felix", "Leonie", "Jonas", "Mia", "Paul"],
    },
    LanguagePack {
        code: "pt",
        name: "Portuguese",
        rtl: false,
        you: "Você",
        titles: [
            "Conversa geral",
            "Equipe de design",
            "Novidades em tecnologia",
            "Clube de leitura",
        ],
        lines: &[
            "A nova versão está bem mais rápida.",
            "Alguém tem as anotações da reunião?",
            "Corrigi um pequeno detalhe na barra lateral.",
            "Vamos revisar a lista antes de sexta?",
            "Ótimo trabalho na página inicial.",
            "Fico fora por uma hora.",
            "O texto está legível desse jeito?",
            "Obrigado a todos pelo retorno.",
        ],
        names: &["Marina", "Gabriel", "Beatriz", "Rafael", "Carla", "Thiago"],
    },
    LanguagePack {
        code: "ru",
        name: "Russian",
        rtl: false,
        you: "Вы",
        titles: [
            "Общий чат",
            "Команда дизайна",
            "Технологии и новости",
            "Чтение на выходные",
        ],
        lines: &[
            "Новая сборка стала заметно быстрее.",
            "У кого-нибудь есть заметки со встречи?",
            "Я поправил небольшую ошибку в боковой панели.",
            "Проверим список задач до пятницы?",
            "Отличная работа над главной страницей.",
            "Я буду недоступен час.",
            "Текст нормально читается в таком размере?",
            "Спасибо всем за быструю обратную связь.",
        ],
        names: &["Анна", "Михаил", "Ольга", "Дмитрий", "Мария", "Иван"],
    },
    LanguagePack {
        code: "ja",
        name: "Japanese",
        rtl: false,
        you: "あなた",
        titles: [
            "雑談ルーム",
            "デザインチーム",
            "テックニュース",
            "週末の読書",
        ],
        lines: &[
            "新しいビルドはかなり速くなりました。",
            "今日の会議のメモは誰か持っていますか？",
            "サイドバーの小さな不具合を直しました。",
            "金曜日までにリストを確認しましょう。",
            "トップページの仕上がりがいいですね。",
            "一時間ほど離席します。",
            "この文字サイズで読みやすいですか？",
            "フィードバックありがとうございます。",
        ],
        names: &["ゆうき", "さくら", "はると", "みさき", "けんた", "あや"],
    },
    LanguagePack {
        code: "ko",
        name: "Korean",
        rtl: false,
        you: "당신",
        titles: ["자유 대화", "디자인 팀", "기술 소식", "주말 독서"],
        lines: &[
            "새 빌드가 훨씬 빨라졌어요.",
            "오늘 회의 기록 가진 분 있나요?",
            "사이드바의 작은 버그를 고쳤습니다.",
            "금요일 전에 목록을 같이 볼까요?",
            "첫 화면이 아주 깔끔해졌네요.",
            "한 시간 정도 자리를 비웁니다.",
            "이 글자 크기로 읽기 편한가요?",
            "빠른 피드백 감사합니다.",
        ],
        names: &["지우", "서연", "민준", "하은", "도윤", "수아"],
    },
    LanguagePack {
        code: "hi",
        name: "Hindi",
        rtl: false,
        you: "आप",
        titles: ["सामान्य चर्चा", "डिज़ाइन टीम", "तकनीकी समाचार", "सप्ताहांत पढ़ाई"],
        lines: &[
            "नया बिल्ड काफी तेज़ लग रहा है।",
            "किसके पास आज की बैठक के नोट्स हैं?",
            "मैंने साइडबार में एक छोटा सुधार किया है।",
            "शुक्रवार से पहले सूची देख लेंगे?",
            "मुख्य पृष्ठ बहुत साफ़ दिख रहा है।",
            "मैं एक घंटे के लिए उपलब्ध नहीं रहूँगा।",
            "क्या यह टेक्स्ट आकार ठीक है?",
            "तेज़ प्रतिक्रिया के लिए धन्यवाद।",
        ],
        names: &["आर्या", "रोहन", "प्रिया", "कबीर", "नेहा", "अर्जुन"],
    },
    LanguagePack {
        code: "ur",
        name: "Urdu",
        rtl: true,
        you: "آپ",
        titles: [
            "عام گفتگو",
            "ڈیزائن ٹیم",
            "ٹیکنالوجی خبریں",
            "ہفتے کی مطالعہ",
        ],
        lines: &[
            "سلام، آپ سب کیسے ہیں؟",
            "آج موسم بہت خوشگوار ہے۔",
            "نیا ورژن جانچ کے لیے تیار ہے۔",
            "براہ کرم اپنی رائے یہاں لکھیں۔",
            "میں صبح تک دستیاب نہیں ہوں۔",
            "اس تبدیلی سے صفحہ بہتر لگ رہا ہے۔",
            "اگلی میٹنگ دس بجے ہوگی۔",
            "ساتھ دینے کا بہت شکریہ۔",
        ],
        names: &["علی", "فاطمہ", "حسن", "عائشہ", "عمر", "زینب"],
    },
    LanguagePack {
        code: "tr",
        name: "Turkish",
        rtl: false,
        you: "Sen",
        titles: [
            "Genel sohbet",
            "Tasarım ekibi",
            "Teknoloji haberleri",
            "Hafta sonu okuması",
        ],
        lines: &[
            "Yeni sürüm çok daha hızlı hissettiriyor.",
            "Bugünkü toplantı notları kimde var?",
            "Kenar çubuğunda küçük bir hata düzelttim.",
            "Cuma'dan önce listeye bakalım mı?",
            "Ana sayfa gerçekten çok net olmuş.",
            "Bir saat kadar çevrimdışı olacağım.",
            "Yazı boyutu böyle iyi görünüyor mu?",
            "Hızlı geri bildirim için teşekkürler.",
        ],
        names: &["Elif", "Emre", "Zeynep", "Mert", "Deniz", "Can"],
    },
    LanguagePack {
        code: "it",
        name: "Italian",
        rtl: false,
        you: "Tu",
        titles: [
            "Chiacchiere generali",
            "Team di design",
            "Notizie tecnologiche",
            "Letture del fine settimana",
        ],
        lines: &[
            "La nuova build sembra molto più veloce.",
            "Qualcuno ha gli appunti della riunione?",
            "Ho sistemato un piccolo problema nella barra laterale.",
            "Rivediamo la lista prima di venerdì?",
            "Ottimo lavoro sulla pagina iniziale.",
            "Sarò offline per un'ora.",
            "Il testo si legge bene così?",
            "Grazie a tutti per il feedback rapido.",
        ],
        names: &["Giulia", "Luca", "Chiara", "Marco", "Elena", "Matteo"],
    },
    LanguagePack {
        code: "nl",
        name: "Dutch",
        rtl: false,
        you: "Jij",
        titles: [
            "Algemene klets",
            "Design-team",
            "Technieuws",
            "Weekendlezen",
        ],
        lines: &[
            "De nieuwe build voelt een stuk sneller.",
            "Heeft iemand de notulen van vandaag?",
            "Ik heb een kleine fout in de zijbalk hersteld.",
            "Zullen we de lijst voor vrijdag doornemen?",
            "De startpagina leest heel prettig.",
            "Ik ben een uur offline.",
            "Is dit lettertype groot genoeg?",
            "Bedankt allemaal voor de snelle reacties.",
        ],
        names: &["Sanne", "Daan", "Lotte", "Sem", "Noor", "Finn"],
    },
    LanguagePack {
        code: "pl",
        name: "Polish",
        rtl: false,
        you: "Ty",
        titles: [
            "Ogólna rozmowa",
            "Zespół projektowy",
            "Nowości technologiczne",
            "Czytanie na weekend",
        ],
        lines: &[
            "Nowa wersja działa znacznie szybciej.",
            "Czy ktoś ma notatki z dzisiejszego spotkania?",
            "Poprawiłem drobny błąd w panelu bocznym.",
            "Przejrzyjmy listę przed piątkiem?",
            "Strona główna wygląda teraz bardzo przejrzyście.",
            "Będę niedostępny przez godzinę.",
            "Czy ten rozmiar tekstu jest wygodny?",
            "Dziękuję wszystkim za szybką reakcję.",
        ],
        names: &["Zofia", "Jakub", "Maja", "Antoni", "Lena", "Piotr"],
    },
    LanguagePack {
        code: "uk",
        name: "Ukrainian",
        rtl: false,
        you: "Ви",
        titles: [
            "Загальний чат",
            "Команда дизайну",
            "Технології та новини",
            "Читання на вихідні",
        ],
        lines: &[
            "Нова збірка працює помітно швидше.",
            "У когось є нотатки з сьогоднішньої зустрічі?",
            "Я виправив невелику помилку в бічній панелі.",
            "Переглянемо список до п'ятниці?",
            "Головна сторінка тепер читається дуже легко.",
            "Я буду недоступний годину.",
            "Чи зручний такий розмір тексту?",
            "Дякую всім за швидкий відгук.",
        ],
        names: &["Олена", "Андрій", "Марія", "Тарас", "Софія", "Богдан"],
    },
    LanguagePack {
        code: "he",
        name: "Hebrew",
        rtl: true,
        you: "אתה",
        titles: [
            "שיחה כללית",
            "צוות עיצוב",
            "חדשות טכנולוגיה",
            "קריאה לסוף השבוע",
        ],
        lines: &[
            "שלום לכולם, מה נשמע?",
            "מזג האוויר היום נעים מאוד.",
            "הגרסה החדשה מוכנה לבדיקה.",
            "אנא כתבו את ההערות שלכם כאן.",
            "לא אהיה זמין עד הבוקר.",
            "השינוי הזה עושה את המסך ברור יותר.",
            "הפגישה הבאה תתקיים בשעה עשר.",
            "תודה לכולם על המעקב.",
        ],
        names: &["דנה", "יוסי", "מיכל", "איתי", "נועה", "עומר"],
    },
    LanguagePack {
        code: "id",
        name: "Indonesian",
        rtl: false,
        you: "Kamu",
        titles: [
            "Obrolan umum",
            "Tim desain",
            "Berita teknologi",
            "Bacaan akhir pekan",
        ],
        lines: &[
            "Versi baru terasa jauh lebih cepat.",
            "Ada yang punya catatan rapat hari ini?",
            "Saya memperbaiki masalah kecil di bilah samping.",
            "Kita tinjau daftarnya sebelum Jumat?",
            "Halaman depan sekarang sangat jelas.",
            "Saya akan offline selama satu jam.",
            "Apakah ukuran teks ini nyaman?",
            "Terima kasih semuanya atas tanggapan cepat.",
        ],
        names: &["Ayu", "Bima", "Citra", "Dimas", "Eka", "Farah"],
    },
    LanguagePack {
        code: "vi",
        name: "Vietnamese",
        rtl: false,
        you: "Bạn",
        titles: [
            "Trò chuyện chung",
            "Nhóm thiết kế",
            "Tin tức công nghệ",
            "Đọc cuối tuần",
        ],
        lines: &[
            "Bản mới chạy nhanh hơn hẳn.",
            "Có ai giữ ghi chú cuộc họp hôm nay không?",
            "Tôi đã sửa một lỗi nhỏ ở thanh bên.",
            "Chúng ta xem lại danh sách trước thứ Sáu nhé?",
            "Trang chủ bây giờ rất dễ đọc.",
            "Tôi sẽ vắng mặt khoảng một tiếng.",
            "Cỡ chữ như vậy có dễ đọc không?",
            "Cảm ơn mọi người đã phản hồi nhanh.",
        ],
        names: &["Lan", "Minh", "Hương", "Tuấn", "Mai", "Khoa"],
    },
    LanguagePack {
        code: "th",
        name: "Thai",
        rtl: false,
        you: "คุณ",
        titles: ["คุยกันทั่วไป", "ทีมออกแบบ", "ข่าวเทคโนโลยี", "อ่านหนังสือวันหยุด"],
        lines: &[
            "เวอร์ชันใหม่รู้สึกเร็วขึ้นมาก",
            "มีใครมีบันทึกการประชุมวันนี้ไหม",
            "ผมแก้บั๊กเล็กน้อยในแถบด้านข้างแล้ว",
            "เรามาทบทวนรายการก่อนวันศุกร์กันไหม",
            "หน้าแรกตอนนี้อ่านง่ายมาก",
            "ผมจะไม่อยู่ออนไลน์ประมาณหนึ่งชั่วโมง",
            "ขนาดตัวอักษรแบบนี้พอดีไหม",
            "ขอบคุณทุกคนสำหรับความคิดเห็น",
        ],
        names: &["น้ำ", "ต้น", "ฟ้า", "ปัน", "มิ้นท์", "โอ๊ต"],
    },
    LanguagePack {
        code: "el",
        name: "Greek",
        rtl: false,
        you: "Εσύ",
        titles: [
            "Γενική συζήτηση",
            "Ομάδα σχεδιασμού",
            "Τεχνολογία και νέα",
            "Ανάγνωση Σαββατοκύριακου",
        ],
        lines: &[
            "Η νέα έκδοση φαίνεται πολύ πιο γρήγορη.",
            "Έχει κανείς τις σημειώσεις της σημερινής συνάντησης;",
            "Διόρθωσα ένα μικρό σφάλμα στην πλευρική στήλη.",
            "Να ελέγξουμε τη λίστα πριν την Παρασκευή;",
            "Η αρχική σελίδα διαβάζεται πολύ καθαρά.",
            "Θα λείψω για μία ώρα.",
            "Είναι εντάξει αυτό το μέγεθος γραμματοσειράς;",
            "Ευχαριστώ όλους για τη γρήγορη απάντηση.",
        ],
        names: &["Μαρία", "Γιώργος", "Ελένη", "Νίκος", "Σοφία", "Πέτρος"],
    },
    LanguagePack {
        code: "sv",
        name: "Swedish",
        rtl: false,
        you: "Du",
        titles: [
            "Allmänt snack",
            "Designlaget",
            "Tekniknyheter",
            "Helgläsning",
        ],
        lines: &[
            "Den nya versionen känns mycket snabbare.",
            "Har någon anteckningarna från dagens möte?",
            "Jag rättade ett litet fel i sidopanelen.",
            "Ska vi gå igenom listan före fredag?",
            "Startsidan är väldigt lätt att läsa nu.",
            "Jag är offline i ungefär en timme.",
            "Är den här textstorleken bekväm?",
            "Tack alla för snabb återkoppling.",
        ],
        names: &["Elin", "Oskar", "Maja", "Lucas", "Alva", "Hugo"],
    },
    LanguagePack {
        code: "cs",
        name: "Czech",
        rtl: false,
        you: "Ty",
        titles: [
            "Obecná diskuse",
            "Designový tým",
            "Technologické novinky",
            "Víkendové čtení",
        ],
        lines: &[
            "Nová verze je znatelně rychlejší.",
            "Má někdo poznámky z dnešní schůzky?",
            "Opravil jsem drobnou chybu v postranním panelu.",
            "Projdeme seznam před pátkem?",
            "Úvodní stránka se teď čte velmi dobře.",
            "Budu hodinu offline.",
            "Je tato velikost písma pohodlná?",
            "Díky všem za rychlou zpětnou vazbu.",
        ],
        names: &["Tereza", "Jakub", "Eliška", "Tomáš", "Anna", "Matěj"],
    },
    LanguagePack {
        code: "ro",
        name: "Romanian",
        rtl: false,
        you: "Tu",
        titles: [
            "Conversație generală",
            "Echipa de design",
            "Știri despre tehnologie",
            "Lectură de weekend",
        ],
        lines: &[
            "Noua versiune se simte mult mai rapidă.",
            "Are cineva notițele de la ședința de azi?",
            "Am reparat o mică eroare în bara laterală.",
            "Hai să verificăm lista până vineri?",
            "Pagina principală se citește foarte clar acum.",
            "Voi fi offline pentru o oră.",
            "Este dimensiunea textului confortabilă?",
            "Mulțumesc tuturor pentru reacțiile rapide.",
        ],
        names: &["Ana", "Andrei", "Maria", "Radu", "Ioana", "Mihai"],
    },
    LanguagePack {
        code: "sw",
        name: "Swahili",
        rtl: false,
        you: "Wewe",
        titles: [
            "Mazungumzo ya jumla",
            "Timu ya ubunifu",
            "Habari za teknolojia",
            "Usomaji wa wikendi",
        ],
        lines: &[
            "Toleo jipya linaonekana kuwa haraka zaidi.",
            "Kuna mtu mwenye maelezo ya mkutano wa leo?",
            "Nimerekebisha hitilafu ndogo kwenye upau wa pembeni.",
            "Tukague orodha kabla ya Ijumaa?",
            "Ukurasa wa mwanzo unasomeka vizuri sana.",
            "Nitakuwa nje ya mtandao kwa saa moja.",
            "Ukubwa huu wa maandishi unafaa?",
            "Asanteni wote kwa majibu ya haraka.",
        ],
        names: &["Amina", "Juma", "Zuri", "Baraka", "Neema", "Hassan"],
    },
    LanguagePack {
        code: "bn",
        name: "Bengali",
        rtl: false,
        you: "আপনি",
        titles: ["সাধারণ আলোচনা", "ডিজাইন দল", "প্রযুক্তির খবর", "সপ্তাহান্তের পাঠ"],
        lines: &[
            "নতুন সংস্করণটি অনেক দ্রুত মনে হচ্ছে।",
            "আজকের সভার নোট কার কাছে আছে?",
            "পাশের বারটিতে একটি ছোট ত্রুটি ঠিক করেছি।",
            "শুক্রবারের আগে তালিকাটি দেখে নেব?",
            "প্রথম পাতা এখন খুব পরিষ্কার দেখাচ্ছে।",
            "আমি এক ঘণ্টার জন্য অনুপস্থিত থাকব।",
            "এই লেখার আকারটি কি আরামদায়ক?",
            "দ্রুত মতামতের জন্য সবাইকে ধন্যবাদ।",
        ],
        names: &["রিয়া", "আরিফ", "নুসরাত", "তানভীর", "মিম", "সাদিক"],
    },
    LanguagePack {
        code: "ta",
        name: "Tamil",
        rtl: false,
        you: "நீங்கள்",
        titles: [
            "பொது உரையாடல்",
            "வடிவமைப்பு குழு",
            "தொழில்நுட்ப செய்திகள்",
            "வார இறுதி வாசிப்பு",
        ],
        lines: &[
            "புதிய பதிப்பு மிக வேகமாக உள்ளது.",
            "இன்றைய கூட்டக் குறிப்புகள் யாரிடம் உள்ளன?",
            "பக்கப் பட்டியில் ஒரு சிறு பிழையை சரிசெய்தேன்.",
            "வெள்ளிக்கிழமைக்கு முன் பட்டியலைப் பார்க்கலாமா?",
            "முகப்புப் பக்கம் இப்போது மிகத் தெளிவாக உள்ளது.",
            "நான் ஒரு மணி நேரம் வெளியே இருப்பேன்.",
            "இந்த எழுத்து அளவு வசதியாக உள்ளதா?",
            "விரைவான கருத்துக்கு அனைவருக்கும் நன்றி.",
        ],
        names: &["அனிதா", "கார்த்திக்", "மீனா", "அருண்", "கவிதா", "விஜய்"],
    },
    LanguagePack {
        code: "az",
        name: "Azerbaijani",
        rtl: false,
        you: "Sən",
        titles: [
            "Ümumi söhbət",
            "Dizayn komandası",
            "Texnologiya xəbərləri",
            "Həftəsonu oxusu",
        ],
        lines: &[
            "Yeni versiya xeyli sürətli görünür.",
            "Bu günkü görüşün qeydləri kimdə var?",
            "Yan paneldə kiçik bir xətanı düzəltdim.",
            "Cümə gününə qədər siyahıya baxaq?",
            "Ana səhifə indi çox aydın oxunur.",
            "Təxminən bir saat oflayn olacağam.",
            "Bu şrift ölçüsü rahatdır?",
            "Sürətli rəy üçün hamıya təşəkkürlər.",
        ],
        names: &["Aylin", "Murad", "Nigar", "Elvin", "Leyla", "Tural"],
    },
];

/// Whether a room is native-language only or a mixed global lounge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomKind {
    /// All messages come from one language pack.
    Native,
    /// Messages mix several languages and scripts.
    Mixed,
}

impl RoomKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Native => "Native",
            Self::Mixed => "Mixed",
        }
    }
}

/// A single chat message in the mock corpus.
#[derive(Clone, Debug)]
pub struct Message {
    pub id: u64,
    pub author: SharedString,
    pub sender_initial: SharedString,
    pub text: SharedString,
    pub time: SharedString,
    pub own: bool,
    pub direction: Direction,
    pub single_emoji: bool,
}

/// A room with precomputed sidebar summary fields.
#[derive(Clone, Debug)]
pub struct Room {
    pub id: usize,
    pub language_code: &'static str,
    pub language_name: SharedString,
    pub language_badge: SharedString,
    pub title: SharedString,
    pub kind: RoomKind,
    pub direction: Direction,
    pub members: u32,
    pub avatar_tone: usize,
    pub avatar: SharedString,
    pub you_label: SharedString,
    pub header_meta: SharedString,
    pub row_meta: SharedString,
    pub messages: Vec<Message>,
    pub preview: SharedString,
    pub time: SharedString,
    pub unread: usize,
}

/// Precompute the single-character avatar label for a sender name.
pub fn initial_of(name: &str) -> SharedString {
    SharedString::from(name.chars().next().unwrap_or('?').to_string())
}

/// SplitMix64 — tiny, fast, and fully deterministic across platforms.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        debug_assert!(upper > 0);
        (self.next_u64() % upper as u64) as usize
    }
}

/// Generate the complete deterministic 150-room mock corpus.
pub fn generate_corpus() -> Vec<Room> {
    let mut rooms = Vec::with_capacity(ROOM_COUNT);

    for (pack_index, pack) in PACKS.iter().enumerate() {
        for variant in 0..ROOMS_PER_LANGUAGE {
            let room_id = pack_index * ROOMS_PER_LANGUAGE + variant;
            let kind = if variant == ROOMS_PER_LANGUAGE - 1 {
                RoomKind::Mixed
            } else {
                RoomKind::Native
            };
            rooms.push(generate_room(room_id, pack, variant, kind));
        }
    }

    rooms
}

fn generate_room(room_id: usize, pack: &LanguagePack, variant: usize, kind: RoomKind) -> Room {
    let seed = 0x7A10_0F00_D15E_A5E5 ^ ((room_id as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let mut rng = Rng::new(seed);

    let direction = if pack.rtl {
        Direction::Rtl
    } else {
        Direction::Ltr
    };
    let count = 28 + rng.range(13);
    let emoji_start = rng.range(EMOJIS.len());
    let mixed_offset = rng.range(MIXED_LINES.len());
    let time_base = 8 * 60 + 15 + (room_id % 11) as u32;

    let mut messages = Vec::with_capacity(count);

    for index in 0..count {
        let (author, raw_text) = match kind {
            RoomKind::Native => {
                let author = pack.names[rng.range(pack.names.len())];
                let raw = pack.lines[rng.range(pack.lines.len())];
                (author, raw)
            }
            RoomKind::Mixed => {
                let author = MIXED_NAMES[rng.range(MIXED_NAMES.len())];
                let raw = MIXED_LINES[(index + mixed_offset) % MIXED_LINES.len()];
                (author, raw)
            }
        };

        let text: String = if index == 1 {
            EMOJIS[(emoji_start + room_id) % EMOJIS.len()].to_string()
        } else if index == 3 {
            let line = match kind {
                RoomKind::Native => pack.lines[rng.range(pack.lines.len())],
                RoomKind::Mixed => MIXED_LINES[(index + mixed_offset) % MIXED_LINES.len()],
            };
            let emoji = EMOJIS[(emoji_start + room_id + 3) % EMOJIS.len()];
            format!("{line} {emoji}")
        } else if index == 4 && (direction.is_rtl() || kind == RoomKind::Mixed) {
            MIXED_POS4.to_string()
        } else {
            raw_text.to_string()
        };

        let minutes = time_base + index as u32 * 2;
        let time = format!("{:02}:{:02}", (minutes / 60) % 24, minutes % 60);
        let direction = first_strong_direction(&text);
        let single_emoji = crate::client::bidi::is_single_emoji(&text);

        messages.push(Message {
            id: room_id as u64 * 1000 + index as u64 + 1,
            author: SharedString::from(author),
            sender_initial: initial_of(author),
            text: SharedString::from(text),
            time: SharedString::from(time),
            own: false,
            direction,
            single_emoji,
        });
    }

    let title: String = if kind == RoomKind::Mixed {
        format!("{} · Global Lounge", pack.name)
    } else {
        pack.titles[variant].to_string()
    };
    let avatar: SharedString = title.chars().next().unwrap_or('?').to_string().into();
    let last = messages.last().expect("rooms always have messages");
    let members = 6 + rng.range(360) as u32;
    let language_badge = SharedString::from(pack.code.to_uppercase());
    let header_meta = SharedString::from(format!(
        "{} · {} members · {}",
        pack.name,
        members,
        kind.label()
    ));
    let row_meta = SharedString::from(format!("{} · {members} members", pack.name));
    let unread = if room_id == 0 {
        0
    } else if rng.range(3) == 0 {
        1 + rng.range(9)
    } else {
        0
    };

    Room {
        id: room_id,
        language_code: pack.code,
        language_name: SharedString::from(pack.name),
        language_badge,
        title: SharedString::from(title),
        kind,
        direction,
        members,
        avatar_tone: room_id % 6,
        avatar,
        you_label: SharedString::from(pack.you),
        header_meta,
        row_meta,
        preview: last.text.clone(),
        time: last.time.clone(),
        unread,
        messages,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::bidi::{
        contains_emoji, contains_ltr_letter, contains_rtl, has_inline_emoji, is_mixed_direction,
        is_single_emoji,
    };

    #[test]
    fn corpus_has_expected_shape() {
        let rooms = generate_corpus();
        assert_eq!(rooms.len(), ROOM_COUNT);
        assert_eq!(rooms.len(), 150);
        assert_eq!(LANGUAGE_COUNT, 30);

        let mut codes: Vec<&str> = rooms.iter().map(|room| room.language_code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), LANGUAGE_COUNT);

        for code in &codes {
            let per_language: Vec<&Room> =
                rooms.iter().filter(|r| r.language_code == *code).collect();
            assert_eq!(per_language.len(), ROOMS_PER_LANGUAGE, "language {code}");
            assert_eq!(
                per_language
                    .iter()
                    .filter(|r| r.kind == RoomKind::Native)
                    .count(),
                4,
                "language {code}"
            );
            assert_eq!(
                per_language
                    .iter()
                    .filter(|r| r.kind == RoomKind::Mixed)
                    .count(),
                1,
                "language {code}"
            );
        }

        for room in &rooms {
            assert!(
                (28..=40).contains(&room.messages.len()),
                "room {} has {} messages",
                room.title,
                room.messages.len()
            );
            assert_eq!(room.preview, room.messages.last().unwrap().text);
            assert_eq!(room.time, room.messages.last().unwrap().time);
        }
    }

    #[test]
    fn required_languages_and_directions_exist() {
        let rooms = generate_corpus();
        for code in ["en", "fr", "zh", "ar", "fa", "ur", "he"] {
            assert!(
                rooms.iter().any(|r| r.language_code == code),
                "missing {code}"
            );
        }
        for code in ["ar", "fa", "ur", "he"] {
            let room = rooms
                .iter()
                .find(|r| r.language_code == code && r.kind == RoomKind::Native)
                .unwrap();
            assert_eq!(room.direction, Direction::Rtl, "{code} should be RTL");
            assert!(
                room.messages.iter().any(|m| contains_rtl(&m.text)),
                "{code} should contain RTL text"
            );
        }
        for code in ["en", "fr", "zh"] {
            let room = rooms
                .iter()
                .find(|r| r.language_code == code && r.kind == RoomKind::Native)
                .unwrap();
            assert_eq!(room.direction, Direction::Ltr, "{code} should be LTR");
        }
    }

    #[test]
    fn every_room_has_emoji_and_bidi_coverage() {
        let rooms = generate_corpus();
        for room in &rooms {
            let single = &room.messages[1];
            assert!(
                is_single_emoji(&single.text),
                "room {} message 1 should be a single emoji, got {:?}",
                room.title,
                single.text
            );

            let inline = &room.messages[3];
            assert!(
                has_inline_emoji(&inline.text),
                "room {} message 3 should have inline emoji, got {:?}",
                room.title,
                inline.text
            );

            if room.direction.is_rtl() || room.kind == RoomKind::Mixed {
                let mixed = &room.messages[4];
                assert!(
                    is_mixed_direction(&mixed.text),
                    "room {} message 4 should mix LTR and RTL, got {:?}",
                    room.title,
                    mixed.text
                );
            }

            if room.kind == RoomKind::Mixed {
                assert!(
                    room.messages.iter().any(|m| contains_rtl(&m.text)),
                    "mixed room {} should contain RTL",
                    room.title
                );
                assert!(
                    room.messages.iter().any(|m| contains_ltr_letter(&m.text)),
                    "mixed room {} should contain LTR letters",
                    room.title
                );
                assert!(
                    room.messages.iter().any(|m| contains_emoji(&m.text)),
                    "mixed room {} should contain emoji",
                    room.title
                );
            }

            assert!(
                room.messages
                    .iter()
                    .all(|m| m.direction == first_strong_direction(&m.text)),
                "stored direction should match text direction in {}",
                room.title
            );
        }
    }

    #[test]
    fn room_ids_titles_and_message_ids_are_unique() {
        let rooms = generate_corpus();
        let mut ids: Vec<usize> = rooms.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), rooms.len());

        let mut titles: Vec<&str> = rooms.iter().map(|r| r.title.as_ref()).collect();
        titles.sort_unstable();
        titles.dedup();
        assert_eq!(titles.len(), rooms.len());

        let mut message_ids: Vec<u64> = rooms
            .iter()
            .flat_map(|r| r.messages.iter().map(|m| m.id))
            .collect();
        message_ids.sort_unstable();
        message_ids.dedup();
        assert_eq!(
            message_ids.len(),
            rooms.iter().map(|r| r.messages.len()).sum::<usize>()
        );
    }

    #[test]
    fn generation_is_deterministic() {
        let first = generate_corpus();
        let second = generate_corpus();

        assert_eq!(first.len(), second.len());
        for (a, b) in first.iter().zip(&second) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.title, b.title);
            assert_eq!(a.preview, b.preview);
            assert_eq!(a.time, b.time);
            assert_eq!(a.unread, b.unread);
            assert_eq!(a.members, b.members);
            assert_eq!(a.messages.len(), b.messages.len());
            for (ma, mb) in a.messages.iter().zip(&b.messages) {
                assert_eq!(ma.id, mb.id);
                assert_eq!(ma.author, mb.author);
                assert_eq!(ma.text, mb.text);
                assert_eq!(ma.time, mb.time);
                assert_eq!(ma.direction, mb.direction);
            }
        }
    }

    #[test]
    fn precomputed_display_fields_match_source_data() {
        let rooms = generate_corpus();
        assert_eq!(rooms[0].language_badge.as_ref(), "EN");
        for room in &rooms {
            assert_eq!(
                room.language_badge.as_ref(),
                room.language_code.to_uppercase().as_str()
            );
            assert_eq!(
                room.header_meta.as_ref(),
                format!(
                    "{} · {} members · {}",
                    room.language_name,
                    room.members,
                    room.kind.label()
                )
                .as_str()
            );
            assert_eq!(
                room.row_meta.as_ref(),
                format!("{} · {} members", room.language_name, room.members).as_str()
            );
            for message in &room.messages {
                let expected_initial = message.author.chars().next().unwrap().to_string();
                assert_eq!(message.sender_initial.as_ref(), expected_initial.as_str());
            }
        }
    }

    #[test]
    fn mixed_rooms_cycle_all_multilingual_lines() {
        let rooms = generate_corpus();
        for room in rooms.iter().filter(|r| r.kind == RoomKind::Mixed) {
            for line in &MIXED_LINES {
                assert!(
                    room.messages.iter().any(|m| m.text == *line),
                    "mixed room {} should include {:?}",
                    room.title,
                    line
                );
            }
        }
    }
}
