<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="Mimar">
  </picture>
</p>
<!-- /logo -->

# Mimar | معمار

Mimar finds the weak points of a design before it is built. You write a system as trust zones, components and the data flows between them, and it gives back a threat model: the weaknesses in the shape of the design, the STRIDE threats of every part, and the control that fixes each weakness. It runs in the browser and on the command line, and needs nothing but Python 3.9.

Open it at **https://siteq8.github.io/Mimar/**. Nothing you type leaves your browser.

![An online shop drawn in four trust zones, with two red flows that carry its most serious weaknesses](docs/screenshot.png)

## What it gives you

- **The drawing**, in the browser version. Zones are bands, the least trusted at the top. A flow with a critical or high weakness is red, one with a medium weakness is amber, and a flow that is not encrypted is dashed.
- **The weaknesses.** Nine checks look at how the parts are arranged. Each finding names the parts involved, says why it matters and gives the control that fixes it. Together they set a score out of 100 and a grade from A to F.
- **The STRIDE register.** Every component and every flow, the threats that apply to it, and a first mitigation for each.

## The model

A model is a short text file. Every line is one statement, and anything after a hash is a comment.

```
name=Online shop

zone internet trust=0 label="Public internet"
zone dmz trust=3 label="Public facing"
zone app trust=6 label="Application"
zone data trust=9 label="Restricted data"

entity customer in internet label="Customer"
entity admin in internet label="Administrator"
process web in dmz label="Web frontend"
process api in app label="Order API"
store orders in data sensitive label="Customer orders"
store cache in app label="Session cache"

flow customer -> web proto=HTTPS encrypted authenticated label="Browse and buy"
flow web -> api proto=HTTP label="Order requests"
flow api -> orders proto=SQL encrypted label="Read and write orders"
flow api -> cache proto=redis label="Session lookups"
flow admin -> orders proto=SQL label="Direct admin queries"
```

| Word | What it describes |
|---|---|
| `zone` | A part of the system with its own level of trust. Zero is ground you do not control, and a higher number is trusted more. |
| `entity` | A person or a system outside yours, such as a customer or a supplier. |
| `process` | A service that does work. |
| `store` | A place where data rests. Add `sensitive` when it holds data that matters. |
| `flow` | Data moving from one component to another. Add `encrypted` and `authenticated` where they are true, and `proto=` for the protocol. |

`encrypted=no` means what it says. A word that Mimar does not know, such as `sensitve`, is named under the model and at the top of the report, because a flag that is skipped in silence can hide a weakness.

## A weak design, and the same one repaired

The last line of the model above is the problem. The administrator sits on the public internet and queries the orders store directly, in the clear, past every tier in between.

```
$ python3 -m mimar analyze examples/shop.mimar

Mimar threat model: Online shop
  score 0/100  grade F
  4 zones, 6 components (2 entities, 2 processes, 2 stores), 5 flows
  8 architecture weaknesses, 39 STRIDE threats

Architecture weaknesses  (most serious first)
  [CRITICAL] Sensitive data store reachable from an untrusted zone
      The store Customer orders holds sensitive data, yet Administrator in an
      untrusted zone can reach it directly. One compromised entry point then
      reaches the data.
      control: Place the store behind an application tier that mediates every
      access, and never expose it to the untrusted zone.
  [HIGH] Cleartext flow crosses a trust boundary
      ...
```

`examples/shop-hardened.mimar` is the same shop with the administrator behind a portal in the application tier and every flow encrypted. It scores 100, with no weaknesses. Reading the two side by side is the quickest way to see what the checks look for. The shop is made up.

## The nine checks

| Weakness | Severity |
|---|---|
| Sensitive data store reachable from an untrusted zone | Critical |
| External entity has direct data store access | High |
| The most trusted zone is reachable from an untrusted zone | High |
| Cleartext flow crosses a trust boundary | High |
| Sensitive data store sits in a low-trust zone | High |
| Unauthenticated flow enters a more trusted zone | Medium |
| Sensitive data flow is not encrypted | Medium |
| Flat architecture with no trust segmentation | Medium |
| External entity shares a zone with a data store | Medium |

A zone counts as untrusted when its trust is 0 or 1. A critical finding takes 30 points off the score, a high one 15 and a medium one 7.

## Install and use

```
pip install https://github.com/SiteQ8/Mimar/releases/download/v0.1.0/mimar-0.1.0-py3-none-any.whl
```

Or run it from a clone:

```
git clone https://github.com/SiteQ8/Mimar.git
cd Mimar
python3 -m mimar analyze examples/shop.mimar
```

```
mimar analyze <file>              print the threat model of a design
mimar analyze <file> --format json|markdown|html --output report.html
mimar example                     print a model to start from
mimar serve                       open the browser version on this machine, from a clone
mimar version
```

`analyze` ends with status 1 when it finds a critical or high weakness, or when there is a word or a name in the file that it could not use, so a pipeline can stop on it. It ends with status 2 when it cannot read the file.

## Limits

Mimar judges the design you wrote, not the system that is running. STRIDE is a checklist, and a full register does not prove that every threat was found. The nine checks cover common mistakes in the shape of a design: they will miss a flaw in the logic, and they may question something you accepted on purpose. It does not replace a review by people who know the system. It attacks nothing.

## Which tool for what

| You have | Use |
|---|---|
| A design, and you want to know where it is weak | Mimar |
| A system to draw, with no judgement on it | [Naqsha](https://github.com/SiteQ8/Naqsha), diagrams from text |
| Parts you would rather drag into place, and a report to hand over | [SecureArch](https://github.com/SiteQ8/SecureArch), a canvas in the browser |
| No design yet | [Bunyan](https://github.com/SiteQ8/Bunyan), which asks about the system and suggests the patterns it needs |

## The name

Mimar is the Arabic word for architect.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Mimar is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The section on anti patterns in the architecture chapter grows with the checks of the tool, and every new check is first tried on two designs, a weak one and a hardened one. It adds:

- STRIDE worked through an online shop part by part, with a first mitigation for each threat (chapter 5, Principles of Security Engineering and Risk)
- One system designed twice, weak and hardened, to show what a decision costs before anything is built (chapter 9, Application Security and Open Banking)
- Nine weak shapes a design can take, such as an administrator who reaches the database straight from the internet, each with the control that fixes it (chapter 11, Security Architecture in Practice)

The [About page](https://siteq8.github.io/Mimar/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

معمار أداة لمن يصمم الأنظمة أو يراجع تصميمها، تكتب لها مناطق النظام ومكوناته وما يجري بينها من بيانات، فترسمه وتبين أين يضعف التصميم وكيف يعالج.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

تزيد قائمة الأخطاء الشائعة في فصل المعمارية مع فحوص الأداة، وكل فحص جديد يجرب قبل ذلك على تصميمين أحدهما ضعيف والآخر محصن.

- تصميمان للنظام نفسه، ضعيف ومحصن، يرى القارئ فيهما أثر القرار قبل البناء (الفصل 3، إدارة المخاطر)
- أسئلة STRIDE مطبقة على متجر إلكتروني مكونا مكونا، مع أول علاج لكل تهديد (الفصل 9، أمن التطبيقات والتطوير الآمن)
- تسعة مواضع يضعف فيها التصميم والضابط الذي يعالج كلا منها، كمدير نظام يصل إلى قاعدة البيانات من الإنترنت مباشرة (الفصل 13، المعمارية الأمنية)

في [صفحة عن الأداة](https://siteq8.github.io/Mimar/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## Licence

MIT. See [LICENSE](LICENSE).
