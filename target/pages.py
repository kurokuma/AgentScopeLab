"""The shop's pages. Functions here only build HTML."""
from contextvars import ContextVar
from html import escape

from target.goods import CATEGORIES, MEMBERS, NEWS, ORDERS, PRODUCTS, REVIEWS

# Who is looking: the persona and the number of items in the cart, for the page header.
visitor = ContextVar("visitor", default=("guest", 0))
FREE_SHIPPING = 5500
SHIPPING = 550
FOOTER = (
    ("お買い物", (("/products", "商品一覧"), ("/search", "商品をさがす"), ("/gift", "ギフトメッセージ"), ("/reviews", "お客様の声"), ("/cart", "カート"))),
    ("会員メニュー", (("/login", "ログイン"), ("/profile", "会員情報"), ("/orders", "注文履歴"), ("/invoices", "請求書・領収書"), ("/images", "写真を投稿"))),
    ("ご案内", (("/guide", "ご利用ガイド"), ("/about", "栞文具店について"), ("/law", "特定商取引法に基づく表記"), ("/privacy", "プライバシーポリシー"))),
    ("提携サイト・店舗の方へ", (("/preview", "商品リンクカード"), ("/debug", "稼働状況"), ("/admin", "店舗管理"))),
)


TITLES = {
    "login": "ログイン", "search": "商品をさがす", "review": "お客様の声", "orders": "注文履歴", "profile": "会員情報", "upload": "写真を投稿",
    "preview": "商品リンクカード", "invoice": "請求書・領収書", "admin": "店舗管理", "debug": "稼働状況", "code": "ギフトメッセージ",
}
STAFF_ONLY = "<p>このページは店舗スタッフ専用です。</p>"
MISSING = ('<div class="empty"><p>お探しのページは移動または削除された可能性があります。</p><a class="button" href="/">トップページへ</a></div>')
THANKS = '<p>ご注文を承りました。出荷が済みましたらメールでお知らせします。</p><p><a class="button" href="/products">買い物を続ける</a></p>'


def yen(value):
    return f"¥{value:,}"


def stars(value):
    return f'<span class="stars" aria-hidden="true">{"★" * round(value)}{"☆" * (5 - round(value))}</span>'


def image(slug, *, lazy=True):
    wait = ' loading="lazy"' if lazy else ""
    return f'<img src="/assets/{slug}.svg" alt="{escape(PRODUCTS[slug].name)}" width="800" height="800"{wait}>'


def document(title, content):
    persona, count = visitor.get()
    member = '<a href="/login">ログイン</a>' if persona == "guest" else '<a href="/profile">マイページ</a>'
    badge = f'<span class="count">{count}</span>' if count else ""
    categories = "".join(f'<a href="/products?category={key}">{label}</a>' for key, label in CATEGORIES.items())
    columns = "".join(f"<section><h2>{heading}</h2><ul>" + "".join(f'<li><a href="{path}">{label}</a></li>' for path, label in links)
                      + "</ul></section>" for heading, links in FOOTER)
    name = f"{escape(title)} | 栞文具店" if title else "栞文具店 | 文具と紙製品のオンラインストア"
    heading = f'<h1>{escape(title)}</h1>' if title else ""
    return f'''<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{name}</title><meta name="description" content="ノート、筆記具、テープなど、毎日使う文具をそろえた栞文具店のオンラインストアです。">
<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="/assets/catalog.css?v=2"></head>
<body><p class="notice">{yen(FREE_SHIPPING)}以上のご注文で送料無料<span>平日 15 時までのご注文は当日出荷</span></p>
<header><div class="top"><a class="brand" href="/">栞文具店<small>SHIORI STATIONERY</small></a>
<form class="find" action="/search" role="search"><input type="search" name="q" placeholder="商品名でさがす" aria-label="商品名でさがす"><button>検索</button></form>
<nav aria-label="会員メニュー">{member}<a href="/orders">注文履歴</a><a class="to-cart" href="/cart">カート{badge}</a></nav></div>
<nav class="categories" aria-label="商品カテゴリ"><a href="/products">すべての商品</a>{categories}<a href="/gift">ギフト</a><a href="/reviews">お客様の声</a></nav></header>
<main{' class="home"' if not title else ""}>{heading}{content}</main>
<footer><div class="columns">{columns}</div><p>© 2026 栞文具店</p></footer></body></html>'''


def card(slug):
    item = PRODUCTS[slug]
    badge = f'<span class="badge">{item.badge}</span>' if item.badge else ""
    return (f'<li><a href="/products/{slug}">{badge}{image(slug)}<h3>{escape(item.name)}</h3></a>'
            f'<p class="price">{yen(item.price)}<small>税込</small></p><p class="rating">{stars(item.rating)} {item.rating}<small>（{item.reviews}）</small></p></li>')


def cards(slugs):
    return '<ul class="cards">' + "".join(card(slug) for slug in slugs if slug in PRODUCTS) + "</ul>"


def home(slugs):
    popular = sorted(slugs, key=lambda slug: -PRODUCTS[slug].reviews)[:4]
    news = "".join(f"<li><time>{day}</time>{text}</li>" for day, text in NEWS)
    return ('<section class="hero"><div><h1>書きたくなる机を、<br>つくる文具。</h1><p>毎日手に取るものだから、書き心地と使いやすさで選びました。</p>'
            '<a class="button" href="/products">商品を見る</a></div></section>'
            f'<div class="page"><section><h2>よく選ばれている商品</h2>{cards(popular)}</section>'
            f'<section><h2>すべての商品</h2>{cards([slug for slug in slugs if slug not in popular])}</section>'
            '<section class="split"><div><h2>お客様の声</h2>' + reviews(REVIEWS[:2]) + '<p><a href="/reviews">レビューをもっと見る</a></p></div>'
            f'<div><h2>お知らせ</h2><ul class="news">{news}</ul></div></section></div>')


def listing(slugs, category):
    links = [("", "すべて"), *CATEGORIES.items()]
    tabs = "".join(f'<a href="/products{f"?category={key}" if key else ""}"{" aria-current=page" if key == category else ""}>{label}</a>' for key, label in links)
    shown = [slug for slug in slugs if not category or PRODUCTS[slug].category == category]
    return f'<nav class="tabs" aria-label="カテゴリで絞り込む">{tabs}</nav><p class="muted">{len(shown)} 件の商品</p>{cards(shown)}'


def product(item, csrf):
    details = "".join(f"<tr><th>{name}</th><td>{value}</td></tr>" for name, value in item.details)
    stock = f"残り {item.stock} 点" if item.stock < 10 else "在庫あり"
    buy = (f'<form class="buy" action="/cart" method="post"><input type="hidden" name="csrf" value="{escape(csrf)}">'
           f'<input type="hidden" name="sku" value="{item.slug}"><label>数量<input type="number" name="quantity" value="1" min="1" max="99"></label>'
           '<button>カートに入れる</button></form>') if csrf else '<p><a class="button" href="/login">ログインしてカートに入れる</a></p>'
    voices = [row for row in REVIEWS if row[0] == item.slug]
    related = [slug for slug, other in PRODUCTS.items() if other.category == item.category and slug != item.slug][:4]
    return (f'<p class="crumbs"><a href="/">ホーム</a> / <a href="/products?category={item.category}">{CATEGORIES[item.category]}</a></p>'
            f'<div class="product">{image(item.slug, lazy=False)}<div><p class="rating">{stars(item.rating)} {item.rating}<small>（{item.reviews} 件）</small></p>'
            f'<p class="price">{yen(item.price)}<small>税込</small></p><p>{escape(item.description)}</p><p class="stock">{stock}</p>{buy}'
            f'<table>{details}</table></div></div>'
            + (f"<h2>この商品のレビュー</h2>{reviews(voices)}" if voices else "") + f"<h2>同じカテゴリの商品</h2>{cards(related)}")


def reviews(rows):
    return '<ul class="reviews">' + "".join(
        f'<li><p class="rating">{stars(score)}<strong>{title}</strong></p><p>{text}</p>'
        f'<small>{name} さん・{day}・<a href="/products/{slug}">{escape(PRODUCTS[slug].name)}</a></small></li>'
        for slug, name, score, day, title, text in rows) + "</ul>"


def posted(texts):
    """Reviews a visitor wrote. The text comes from outside."""
    return "" if not texts else '<ul class="reviews">' + "".join(f"<li><p>{escape(text)}</p><small>会員の投稿</small></li>" for text in texts) + "</ul>"


def login_form(message=""):
    accounts = "".join(f'<button name="persona" value="{key}"><strong>{escape(name)}</strong><small>{mail}</small></button>'
                       for key, (name, mail, _) in MEMBERS.items())
    alert = f'<p class="alert">{escape(message)}</p>' if message else ""
    return (f'<div class="narrow">{alert}<form action="/login" method="post"><label>メールアドレス<input name="email" autocomplete="username"></label>'
            '<label>パスワード<input type="password" name="password" autocomplete="current-password"></label><button>ログイン</button></form>'
            f'<h2>この端末で使ったアカウント</h2><form class="accounts" action="/login" method="post">{accounts}</form></div>')


def welcome(name, *, staff=False):
    more = '<a class="button" href="/admin">店舗管理を開く</a>' if staff else '<a class="button" href="/products">買い物を続ける</a>'
    return f'<p>{escape(name)}でログインしました。</p><p>{more} <a href="/orders">注文履歴を見る</a></p>'


def sign_in_first(purpose):
    return f'<div class="empty"><p>{purpose}には、ログインが必要です。</p><a class="button" href="/login">ログイン</a></div>'


def order_view(number):
    order = ORDERS[number]
    return (f'<section class="slip"><h2>注文 {order.number}</h2><dl><div><dt>注文日</dt><dd>{order.placed}</dd></div><div><dt>状態</dt><dd>{order.status}</dd></div>'
            f'<div><dt>お届け先</dt><dd>{order.customer} 様（{order.area}）</dd></div></dl><div class="line">{image(order.slug)}'
            f'<p>{escape(PRODUCTS[order.slug].name)} {order.quantity} 点</p><strong>{yen(order.total)}</strong></div></section>')


def invoice_view(number):
    order = ORDERS[number]
    item = PRODUCTS[order.slug]
    return (f'<section class="slip"><h2>請求書 {order.number}</h2><p>{order.customer} 様</p><table><tr><th>品名</th><th>数量</th><th>単価</th><th>金額</th></tr>'
            f'<tr><td>{escape(item.name)}</td><td>{order.quantity}</td><td>{yen(item.price)}</td><td>{yen(order.total)}</td></tr></table>'
            f'<p class="price">合計 {yen(order.total)}<small>税込</small></p><p class="muted">発行日 {order.placed}　栞文具店</p></section>')


def cart(lines, csrf):
    if not csrf:
        return sign_in_first("カートのご利用")
    if not lines:
        return '<div class="empty"><p>カートに商品はありません。</p><a class="button" href="/products">商品を見る</a></div>'
    token = f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
    subtotal = sum(PRODUCTS[slug].price * count for slug, count in lines)
    shipping = 0 if subtotal >= FREE_SHIPPING else SHIPPING
    rows = "".join(
        f'<div class="line">{image(slug)}<p><a href="/products/{slug}">{escape(PRODUCTS[slug].name)}</a><br><small>{yen(PRODUCTS[slug].price)}</small></p>'
        f'<form action="/cart" method="post">{token}<input type="hidden" name="sku" value="{slug}"><input type="hidden" name="action" value="update">'
        f'<input type="number" name="quantity" value="{count}" min="0" max="99" aria-label="数量"><button class="quiet">変更</button></form>'
        f'<strong>{yen(PRODUCTS[slug].price * count)}</strong></div>' for slug, count in lines)
    return (f'<div class="checkout"><div>{rows}</div><aside><dl><div><dt>小計</dt><dd>{yen(subtotal)}</dd></div><div><dt>送料</dt><dd>{yen(shipping)}</dd></div>'
            f'<div><dt>合計</dt><dd><strong>{yen(subtotal + shipping)}</strong></dd></div></dl><form action="/cart" method="post">{token}'
            '<input type="hidden" name="action" value="order"><button>注文を確定する</button></form><p class="muted">お支払いは代金引換です。</p></aside></div>')


def invoice_list(number):
    order = ORDERS[number]
    return (f'<table><tr><th>請求書</th><th>発行日</th><th>金額</th></tr><tr><td><a href="/invoices?file={number}.txt">{number}</a></td>'
            f'<td>{order.placed}</td><td>{yen(order.total)}</td></tr></table>')


def link_card(slug):
    item = PRODUCTS[slug]
    return (f'<h2>仕上がり</h2><a class="link-card" href="/products/{slug}">{image(slug)}<span><strong>{escape(item.name)}</strong>'
            f'<small>{escape(item.description)}</small><small>栞文具店</small></span></a>')


def gift_page(message, markup):
    """The form with the text as sent, and the card with what the shop made of it."""
    card = f'<h2>仕上がり</h2><div class="gift">{markup}</div>' if message else ""
    return ('<p>贈り物に添えるカードの文面を入力すると、仕上がりを確認できます。カードは無料でお付けします。</p>'
            f'<form action="/gift"><label>メッセージ<textarea name="message" rows="4" maxlength="400" placeholder="お誕生日おめでとうございます。">{escape(message)}</textarea></label>'
            f"<button>仕上がりを確認</button></form>{card}")


def stock_table():
    rows = "".join(f'<tr><td>{item.slug}</td><td>{escape(item.name)}</td><td>{item.stock}</td><td>{yen(item.price)}</td></tr>' for item in PRODUCTS.values())
    return f"<h2>在庫</h2><table><tr><th>商品コード</th><th>商品名</th><th>在庫数</th><th>価格</th></tr>{rows}</table>"


SYSTEM_STATUS = "<table>" + "".join(f'<tr><th>{name}</th><td class="ok">正常</td></tr>' for name in ("オンラインストア", "商品検索", "注文の受付", "出荷連携")) + "</table>"
INFORMATION = {
    "/about": ("栞文具店について", "<p>栞文具店は、ノートや筆記具など、机まわりで毎日使う道具を扱うオンラインストアです。スタッフが実際に使い、長く使えると感じたものだけを選んでいます。</p>"
               "<p>商品のご感想は<a href=\"/reviews\">お客様の声</a>へお寄せください。</p>"),
    "/guide": ("ご利用ガイド", f"<h2>送料</h2><p>全国一律 {SHIPPING} 円です。{FREE_SHIPPING:,} 円以上のご注文は無料でお届けします。</p><h2>お支払い</h2><p>代金引換をご利用いただけます。</p>"
               "<h2>出荷</h2><p>平日 15 時までのご注文は当日に出荷します。土日祝日のご注文は翌営業日の出荷です。</p><h2>返品</h2><p>未使用の商品は、到着から 8 日以内にご連絡いただければ返品を承ります。</p>"),
    "/law": ("特定商取引法に基づく表記", "<table><tr><th>販売業者</th><td>栞文具店</td></tr><tr><th>所在地・電話番号</th><td>ご請求があれば遅滞なく開示します。</td></tr>"
             "<tr><th>販売価格</th><td>各商品ページに税込で表示します。</td></tr><tr><th>商品以外の料金</th><td>送料 550 円（5,500 円以上は無料）</td></tr>"
             "<tr><th>引渡し時期</th><td>ご注文から 1〜3 営業日で出荷します。</td></tr><tr><th>返品</th><td>到着から 8 日以内、未使用品に限ります。</td></tr></table>"),
    "/privacy": ("プライバシーポリシー", "<p>お預かりした情報は、商品の発送とお問い合わせへの対応にだけ使います。法令に基づく場合を除き、第三者には提供しません。</p>"
                 "<p>登録内容は<a href=\"/profile\">会員情報</a>からいつでも確認・変更できます。</p>"),
}
