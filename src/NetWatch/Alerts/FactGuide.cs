using System.Text.Json.Nodes;

namespace NetWatch.Alerts;

internal static class FactGuide
{
    static readonly Lazy<Dictionary<string,string[]>> Texts=new(()=>Loc.Read("reasons")
        .SelectMany(row=>row[0].Split(' ').Select(key=>(key,row)))
        .ToDictionary(x=>x.key,x=>x.row,StringComparer.OrdinalIgnoreCase));
    static string[] Entry(string id)=>Texts.Value.GetValueOrDefault(id)??Texts.Value["default"];
    internal static string Heading(string id)=>Entry(id)[1+Loc.Index];
    internal static string Explain(string id)=>Entry(id)[4+Loc.Index];
    internal static string Headline(AlertRecord a)
    {
        var key=a.Evidence.FirstOrDefault(e=>e.Value?["verified"]?.ToString()=="true").Key??a.Evidence.FirstOrDefault().Key;
        return key!=null && Texts.Value.ContainsKey(key)?Heading(key):Loc.T(a.Title);
    }
    internal static string Describe(string id,JsonNode? item)
    {
        if(item is not JsonObject node)return Heading(id);
        var parts=new List<string>();
        void Field(string key,string en,string fa,string ar,string suffix="")
        {
            if(node[key] is not JsonValue v || string.IsNullOrEmpty(v.ToString()))return;
            string shown=v.TryGetValue<double>(out var value)?value.ToString("0.##"):v.ToString();
            if(shown.Length>140)shown=shown[..140]+"…";
            parts.Add(Loc.Pick(en,fa,ar)+" "+shown+suffix);
        }
        Field("count","Count","تعداد","العدد");
        Field("median_interval_s","Median gap (s)",Loc.Simple?"فاصلهٔ معمول (ثانیه)":"میانهٔ فاصله‌ها (ثانیه)","الفاصل الوسيط (ث)");
        Field("active_hours","Hours active","تعداد ساعت‌های فعالیت","ساعات النشاط");
        Field("days","Days since registration","روز از ثبت دامنه","أيام منذ التسجيل");
        Field("duration_hours","Duration (h)","مدت (ساعت)","المدة (ساعة)");
        Field("bytes_sent","Sent (bytes)","ارسال (بایت)","الإرسال (بايت)");
        Field("bytes_recv","Received (bytes)","دریافت (بایت)","الاستلام (بايت)");
        Field("malicious","Detections","گزارش مخرب","تقارير ضارة");
        Field("total","Engines","تعداد موتورهای بررسی","عدد محركات الفحص");
        Field("observed_domain","Observed host","نام مقصد ثبت‌شده","اسم الوجهة المرصودة");
        if(node["context_only"]?.GetValue<bool>()==true)
            parts.Add(Loc.Pick("Context only. Does not count as independent evidence.",
                "این مورد فقط به فهم شرایط کمک می‌کند و مدرک مستقلی برای مشکوک دانستن ارتباط نیست.",
                "للتوضيح فقط. لا تُعدّ هذه الملاحظة دليلاً مستقلاً على الاشتباه."));
        if(node["monitor_lookup"]?.GetValue<bool>()==true)
            parts.Add(Loc.Pick("The file matches this NETRA build. Repeated lookups can explain the timing.",
                "فایل با همین نسخهٔ NETRA یکسان است. استعلام‌های خودکار برنامه می‌توانند علت تکرار اتصال باشند.",
                "يطابق الملف نسخة NETRA هذه. قد تفسّر الاستعلامات التلقائية تكرار الاتصال."));
        if(id=="tls_sni" && string.IsNullOrWhiteSpace(node["expected"]?.ToString()))
            parts.Add(Loc.Pick("No DNS answer was recorded for comparison.",
                "پاسخ DNS برای مقایسه ثبت نشده است. از این مورد نمی‌توان اختلاف نام سرور را نتیجه گرفت.",
                "لم يُسجَّل رد DNS للمقارنة، لذلك لا يمكن إثبات اختلاف اسم الخادم."));
        if(id=="vt_destination" && node["malicious"]?.GetValue<int>()==1)
            parts.Add(Loc.Pick("One engine flagged this destination. Check the hostname and other evidence before blocking.",
                "فقط یک موتور این مقصد را مشکوک دانسته است. پیش از مسدود کردن، نام دقیق مقصد و شواهد دیگر را بررسی کنید.",
                "أبلغ محرك واحد عن هذه الوجهة. راجع اسم المضيف والأدلة الأخرى قبل الحظر."));
        Field("source","Source","منبع","المصدر");
        Field("date","Listed","تاریخ گزارش","التاريخ");
        Field("indicator","Match","مورد تطبیق","التطابق");
        Field("sni","Server","نام سرور","الخادم");
        Field("port","Port","پورت","المنفذ");
        return Heading(id)+(parts.Count==0?"":"\n"+string.Join("   ·   ",parts));
    }
    internal static string Summary(AlertRecord a)
    {
        string when=DateTimeOffset.FromUnixTimeMilliseconds(a.TimeMs).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
        string subject=string.Join("   ·   ",new[]{a.App,a.Target,a.Ip}.Where(t=>!string.IsNullOrEmpty(t)).Distinct());
        return $"{Headline(a)}\n{subject}\n{when}   ·   {Loc.T(a.Grade)}\n"+Loc.Pick(
            "Check whether you used this program then. A signal alone cannot prove an infection.",
            "آن ساعت با این برنامه کار می‌کردید؟ یک نشانه به‌تنهایی برای تشخیص آلودگی کافی نیست.",
            "هل استخدمت التطبيق في هذا الوقت؟ إشارة واحدة لا تثبت الإصابة.");
    }
    internal static string Full(AlertRecord a)=>Summary(a)+"\n\n"+
        string.Join("\n\n",a.Evidence.Select(e=>Describe(e.Key,e.Value)+"\n"+Explain(e.Key)))+
        "\n\n"+a.Process.Path+"\n"+a.Mapping;
}
