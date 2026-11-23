# יומן פרומפטים

תיבת השאלה עונה לפי JSON מ-`src/ai/context_builder.py`: סיכום ההקלטה, עסקאות ה-HTTP שעל המסך, וראיות המנתח. הנתיב לקובץ והבייטים הגולמיים אינם במילון.

ברירת המחדל היא הסטאב ב-`src/ai/qa_service.py`. הוא אינו קורא את `OPENAI_API_KEY`. פרומפט המערכת נשלח רק כאשר **Use the API** מסומן וקיים מפתח. הבדיקות רצות על הסטאב.

## פרומפט המערכת

נשלח כהודעת system, עם `temperature` 0 ותשובה שהיא אובייקט JSON. הודעת המשתמש מכילה את השאלה, את פריים הבקשה שנבחר או `null`, ואת הקונטקסט.

> Answer the question using only the JSON context. The context is a capture summary, HTTP transactions, and evidence frames. No capture file is available. If the context does not support the question, say so and use an empty evidence_frames list. Never invent a frame number. Reply with a JSON object with keys text, evidence_frames, and confidence. confidence is a number from 0 to 1.

פריים שהמודל מציין ואינו בקונטקסט פוסל את כל התשובה. המסך מציג אז רשימת פריימים ריקה ו-confidence 0. קריאה שנכשלה מחזירה: "The API call failed. No frame was taken from it."

## כללי הסטאב

כל תשובה היא טקסט, מספרי פריים, ו-confidence בין 0 ל-1. כשהקונטקסט אינו תומך בשאלה, הטקסט אומר זאת, רשימת הפריימים ריקה, וה-confidence הוא 0. פריים שלא נמסר בקונטקסט אינו מצוטט, גם אם מספר הפריים הופיע בשאלה.

הסטאב בוחר כלל אחד לפי טקסט השאלה, בסדר הזה:

1. `slowest` — הבקשה האיטית ביותר שיש לה זמן מדוד.
2. `status` — קוד הסטטוס של העסקה שהשאלה מציינת.
3. `how many` או `number of requests` — כמה בקשות נשלחו ל-Host אחד.
4. `method` או `uri` — המתודה וה-URI של פריים אחד. נבדק לפני כלל ה-stream, כי שני סוגי השאלות יכולים להתחיל ב-what.
5. `what happened`, `stream` או `selected` — מה קרה על הסוקט.
6. כל השאר — הקונטקסט אינו תומך בשאלה.

עסקה מזוהה לפי מספר פריים (`frame 13` או `frame #13`), ואם אין כזה לפי URI כגון `/v1`, ואם אין כזה לפי השורה שנבחרה במסך. `/` לבדו הוא שורש האתר ונחשב URI, כולל בשאלה `for /?`. נדרשת התאמה אחת. שתי התאמות, או אפס, הן סירוב בלי פריימים.

- השוואת Host מדויקת אחרי אותיות קטנות. `example.com` אינו סופר את `api.example.com`.
- פריים תשובה אינו חוזר על שורת הבקשה. המתודה וה-URI נלקחים מהעסקה שבבעלותה הפריים.
- stream הוא כתובות הלקוח והשרת שעל העסקה. התשובה מכסה כל עסקה על אותה רביעייה. ה-confidence הוא הנמוך מבין השורות, כי הפסקה היא טענה אחת.
- ספירת בקשות מצטטת רק פריימי בקשה. הספירה ודאית בהינתן השורות, ולכן ה-confidence נשאר 1.

## הכשל: הבקשה האיטית ביותר

הגרסה הראשונה התייחסה ל-`response_time_ms` חסר כאל אינסוף. בפיקסצ'ר, `POST /hang` בלי תשובה (פריים 9) ניצח את `GET /get`, שלקח 500 ms. פריים 9 דווח כבקשה האיטית ביותר.

התיקון: זמן חסר אינו מדידה ואינו מתחרה. מדורגות רק עסקאות עם `response_time_ms`. אם לא נמדד זמן, הסטאב אומר שהקונטקסט אינו תומך בשאלה ואינו מצטט פריימים. כשכמה עסקאות חולקות את הזמן המנצח, מצוין פריים הבקשה המוקדם וה-confidence יורד ל-0.5.

## חמש שאלות הפיקסצ'ר

הפיקסצ'ר נבנה ב-`tests/test_ai_qa.py` מאובייקטי `PacketRecord`. אין קובץ הקלטה.

| פריים | מה יש בו |
| --- | --- |
| 4 | `GET example.com /get` מ-`10.0.0.1:50000` אל `10.0.0.2:80` |
| 7 | סטטוס 200 לפריים 4, 500 ms אחר כך |
| 9 | `POST example.com /hang` על אותו סוקט, בלי תשובה |
| 12 | `GET api.example.com /v1` מ-`10.0.0.1:50001` אל `10.0.0.2:80` |
| 13 | סטטוס 404 לפריים 12, 250 ms אחר כך |

1. **Which request was the slowest?**
   `The slowest request is GET /get to example.com, 500.000 ms.`
   פריימים 4, 7. confidence 1.0.
   פריים 9 אינו ראיה. זה הכשל שלמעלה.

2. **What status code was returned for /v1?**
   `GET /v1 to api.example.com returned status 404.`
   פריימים 12, 13. confidence 1.0.
   ה-200 בפריים 7 שייך לעסקה אחרת.

3. **How many requests were sent to host example.com?**
   `2 requests to example.com.`
   פריימים 4, 9. confidence 1.0.
   הבקשה אל `api.example.com` (פריים 12) אינה נספרת.

4. **What happened on the selected stream?**
   פריים הבקשה שנבחר הוא 4.
   `On 10.0.0.1:50000 -> 10.0.0.2:80: GET /get returned 200 in 500.000 ms (request frame 4, response frame 7). POST /hang has no matched response (frame 9).`
   פריימים 4, 7, 9. confidence 0.5, כי `/hang` לא הותאם.
   פריימים 12 ו-13 הם הסוקט השני.

5. **What are the method and URI of frame 13?**
   `Frame 13 is GET /v1.`
   פריימים 12, 13. confidence 1.0.
   פריים 13 הוא התשובה. המתודה וה-URI נלקחים מהבקשה של אותה עסקה.
