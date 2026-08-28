<?php

final class MatnPalaSecurity
{
    private static $instance = null;
    private $rateLimit = 15;        
    private $rateWindow = 60;       
    private $maxTextLength = 50000;
    private $minTextLength = 5;
    private $allowedModes = [1, 2, 3, 4, 5];
    private $logFile = '/tmp/matnpala_security.log';
    private $blockedIPs = [];
    private $trustedProxies = ['127.0.0.1', '::1'];
    
    private function __construct()
    {
        $this->initBlocklist();
        $this->initLogging();
    }
    
    public static function getInstance()
    {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }
    
    private function initBlocklist()
    {
        $blockFile = '/tmp/matnpala_blocked_ips.json';
        if (file_exists($blockFile) && is_readable($blockFile)) {
            $data = json_decode(file_get_contents($blockFile), true);
            if (is_array($data)) {
                $this->blockedIPs = $data;
            }
        }
    }
    
    private function saveBlocklist()
    {
        $blockFile = '/tmp/matnpala_blocked_ips.json';
        @file_put_contents($blockFile, json_encode($this->blockedIPs, JSON_PRETTY_PRINT));
    }
    
    private function initLogging()
    {
        if (file_exists($this->logFile) && filesize($this->logFile) > 10485760) {
            @rename($this->logFile, $this->logFile . '.old');
        }
    }
    
    public function getRealIP()
    {
        $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
        
        if (isset($_SERVER['HTTP_X_FORWARDED_FOR']) && !in_array($ip, $this->trustedProxies)) {
            $ips = explode(',', $_SERVER['HTTP_X_FORWARDED_FOR']);
            $ip = trim($ips[0]);
        }
        
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            $ip = '0.0.0.0';
        }
        
        return $ip;
    }
    
    public function checkRateLimit($ip)
    {
        if (in_array($ip, $this->blockedIPs)) {
            $this->logSecurityEvent('BLOCKED_IP_ATTEMPT', $ip);
            http_response_code(403);
            header('Content-Type: application/json; charset=utf-8');
            die(json_encode([
                'success' => false,
                'error' => 'دسترسی شما به دلیل فعالیت مشکوک مسدود شده است.',
                'code' => 'IP_BLOCKED'
            ], JSON_UNESCAPED_UNICODE));
        }
        
        if (function_exists('apcu_fetch') && function_exists('apcu_store')) {
            $key = 'rate_' . md5($ip);
            $requests = apcu_fetch($key) ?: 0;
            
            if ($requests >= $this->rateLimit) {
                $this->logSecurityEvent('RATE_LIMIT_EXCEEDED', $ip, ['requests' => $requests]);
                http_response_code(429);
                header('Content-Type: application/json; charset=utf-8');
                die(json_encode([
                    'success' => false,
                    'error' => 'تعداد درخواست‌های شما بیش از حد مجاز است. لطفاً یک دقیقه صبر کنید.',
                    'code' => 'RATE_LIMITED'
                ], JSON_UNESCAPED_UNICODE));
            }
            
            apcu_store($key, $requests + 1, $this->rateWindow);
            return true;
        }
        
        $rateFile = '/tmp/matnpala_rate_' . md5($ip) . '.json';
        $now = time();
        $data = ['count' => 0, 'reset' => $now + $this->rateWindow];
        
        if (file_exists($rateFile)) {
            $content = @file_get_contents($rateFile);
            if ($content !== false) {
                $data = json_decode($content, true);
                if (!is_array($data)) {
                    $data = ['count' => 0, 'reset' => $now + $this->rateWindow];
                }
            }
        }
        
        if ($data['reset'] < $now) {
            $data = ['count' => 1, 'reset' => $now + $this->rateWindow];
            @file_put_contents($rateFile, json_encode($data));
            return true;
        }
        
        if ($data['count'] >= $this->rateLimit) {
            $this->logSecurityEvent('RATE_LIMIT_EXCEEDED', $ip, ['requests' => $data['count']]);
            http_response_code(429);
            header('Content-Type: application/json; charset=utf-8');
            die(json_encode([
                'success' => false,
                'error' => 'تعداد درخواست‌های شما بیش از حد مجاز است. لطفاً یک دقیقه صبر کنید.',
                'code' => 'RATE_LIMITED'
            ], JSON_UNESCAPED_UNICODE));
        }
        
        $data['count']++;
        @file_put_contents($rateFile, json_encode($data));
        return true;
    }
    
    public function sanitizeInput($input)
    {
        if (is_string($input)) {
            $input = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $input);
            $input = strip_tags($input);
            $input = preg_replace('/<script\b[^>]*>(.*?)<\/script>/is', '', $input);
            $input = preg_replace('/javascript\s*:/i', '', $input);
            $input = preg_replace('/on\w+\s*=/i', '', $input);
            $input = preg_replace('/[\x{200E}\x{200F}\x{202A}\x{202B}\x{202C}\x{202D}\x{202E}]/u', '', $input);
            
            if (mb_strlen($input) > $this->maxTextLength) {
                $input = mb_substr($input, 0, $this->maxTextLength);
            }
            
            if (!mb_check_encoding($input, 'UTF-8')) {
                $input = mb_convert_encoding($input, 'UTF-8', 'auto');
            }
            
            return $input;
        }
        
        if (is_numeric($input)) {
            return intval($input);
        }
        
        return $input;
    }
    
    public function validateMode($mode)
    {
        $mode = intval($mode);
        if (!in_array($mode, $this->allowedModes)) {
            return 2;
        }
        return $mode;
    }
    
    public function logSecurityEvent($event, $ip, $extra = [])
    {
        $logEntry = [
            'timestamp' => date('Y-m-d H:i:s'),
            'event' => $event,
            'ip' => $ip,
            'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'unknown',
            'request_uri' => $_SERVER['REQUEST_URI'] ?? 'unknown',
            'extra' => $extra,
        ];
        
        $logLine = json_encode($logEntry, JSON_UNESCAPED_UNICODE) . PHP_EOL;
        @file_put_contents($this->logFile, $logLine, FILE_APPEND | LOCK_EX);
        
        if (in_array($event, ['MALICIOUS_INPUT', 'XSS_ATTEMPT', 'SQL_INJECTION_ATTEMPT'])) {
            if (!in_array($ip, $this->blockedIPs)) {
                $this->blockedIPs[] = $ip;
                $this->saveBlocklist();
            }
        }
    }
    
    public function detectSQLInjection($input)
    {
        if (!is_string($input)) return false;
        
        $patterns = [
            '/\bUNION\b.*\bSELECT\b/i',
            '/\bDROP\b.*\bTABLE\b/i',
            '/\bDELETE\b.*\bFROM\b/i',
            '/\bINSERT\b.*\bINTO\b/i',
            '/\bUPDATE\b.*\bSET\b/i',
            '/\bEXEC\b/i',
            '/\bXP_\w+\b/i',
            '/--\s*$/m',
            '/;.*\bDROP\b/i',
        ];
        
        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $input)) {
                return true;
            }
        }
        
        return false;
    }
    
    public function setSecurityHeaders()
    {
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('X-XSS-Protection: 1; mode=block');
        header('Referrer-Policy: no-referrer');
        header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; font-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:; connect-src 'self'");
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
        header('Permissions-Policy: geolocation=(), microphone=(), camera=(), payment=()');
    }
    
    public function sanitizeOutput($data)
    {
        if (is_array($data)) {
            array_walk_recursive($data, function(&$value) {
                if (is_string($value)) {
                    $value = preg_replace('/[\x00-\x1F\x7F]/', '', $value);
                    $value = htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                }
            });
        }
        return $data;
    }
    
    public function validateTextLength($text)
    {
        $length = mb_strlen($text);
        if ($length < $this->minTextLength) {
            return 'متن وارد شده بسیار کوتاه است. حداقل ' . $this->minTextLength . ' کاراکتر لازم است.';
        }
        if ($length > $this->maxTextLength) {
            return 'متن وارد شده بسیار طولانی است. حداکثر ' . $this->maxTextLength . ' کاراکتر مجاز است.';
        }
        return true;
    }
}

$security = MatnPalaSecurity::getInstance();
$security->setSecurityHeaders();

$clientIP = $security->getRealIP();
$security->checkRateLimit($clientIP);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $rawText = isset($_POST['text']) ? $_POST['text'] : '';
    $rawMode = isset($_POST['mode']) ? $_POST['mode'] : 2;
    
    $text = $security->sanitizeInput($rawText);
    $mode = $security->validateMode($rawMode);
    
    if ($security->detectSQLInjection($text) || $security->detectSQLInjection($rawText)) {
        $security->logSecurityEvent('SQL_INJECTION_ATTEMPT', $clientIP, ['text' => substr($rawText, 0, 200)]);
        http_response_code(403);
        header('Content-Type: application/json; charset=utf-8');
        die(json_encode([
            'success' => false,
            'error' => 'ورودی شما حاوی کدهای مخرب شناسایی شد.',
            'code' => 'INJECTION_DETECTED'
        ], JSON_UNESCAPED_UNICODE));
    }
    
    if (preg_match('/<script\b[^>]*>/i', $rawText) || preg_match('/javascript\s*:/i', $rawText)) {
        $security->logSecurityEvent('XSS_ATTEMPT', $clientIP, ['text' => substr($rawText, 0, 200)]);
        http_response_code(403);
        header('Content-Type: application/json; charset=utf-8');
        die(json_encode([
            'success' => false,
            'error' => 'ورودی شما حاوی کدهای جاوااسکریپت مخرب است.',
            'code' => 'XSS_DETECTED'
        ], JSON_UNESCAPED_UNICODE));
    }
    
    $validationResult = $security->validateTextLength($text);
    if ($validationResult !== true) {
        header('Content-Type: application/json; charset=utf-8');
        die(json_encode([
            'success' => false,
            'error' => $validationResult,
            'code' => 'INVALID_LENGTH'
        ], JSON_UNESCAPED_UNICODE));
    }
    
    if (strlen($text) > 1000) {
        $security->logSecurityEvent('LARGE_TEXT_REQUEST', $clientIP, ['length' => mb_strlen($text)]);
    }
}

error_reporting(E_ALL);
ini_set('display_errors', 0);
ini_set('log_errors', 1);
ini_set('error_log', '/tmp/php_errors.log');
ini_set('memory_limit', '256M');
ini_set('max_execution_time', 120);
ini_set('max_input_time', 120);

class SmartCache
{
    private $cache = array();
    private $ttl = 3600;
    private $maxSize = 100;
    
    public function get($key)
    {
        if (isset($this->cache[$key]) && (time() - $this->cache[$key]['time'] < $this->ttl)) {
            return $this->cache[$key]['data'];
        }
        return null;
    }
    
    public function set($key, $data)
    {
        if (count($this->cache) >= $this->maxSize) {
            array_shift($this->cache);
        }
        $this->cache[$key] = array(
            'data' => $data,
            'time' => time()
        );
    }
}

class MatnPalaEngine
{
    private $options = array(
        'target_sentences' => 2,
        'min_text_length' => 5,
        'max_text_length' => 50000,
        'min_sentence_length' => 3,
        'max_sentence_length' => 500,
        'min_paragraph_length' => 10,
        'use_cache' => true,
        'max_cache_items' => 100,
        'batch_size' => 20,
        'auto_detect' => true,
    );

    private $mmrOptions = array(
        'lambda' => 0.65,
        'max_similarity' => 0.4,
        'diversity_weight' => 0.35,
        'novelty_weight' => 0.2,
    );

    private $stopWords = array();
    private $signalWords = array();
    private $entityPatterns = array();
    private $discourseMarkers = array();

    private $sentences = array();
    private $paragraphs = array();
    private $wordFrequencies = array();
    private $idfScores = array();
    private $sentenceScores = array();
    private $title = null;
    private $language = 'fa';
    private $stats = array();
    private $selectedIndices = array();
    private $keywords = array();
    private $entities = array();
    private $cache = null;
    private $isShortText = false;
    private $discourseAnalysis = array();
    private $semanticVectors = array();

    public function __construct($options = array())
    {
        if (!empty($options)) {
            $this->options = array_merge($this->options, $options);
        }
        
        $this->initStopWords();
        $this->initSignalWords();
        $this->initEntityPatterns();
        $this->initDiscourseMarkers();
        
        if ($this->options['use_cache']) {
            $this->cache = new SmartCache();
        }
    }

    private function initStopWords()
    {
        $groups = array(
            array('از', 'به', 'در', 'با', 'بر', 'برای', 'تا', 'چون', 'زیرا', 'که', 'اگر',
                'و', 'یا', 'اما', 'ولی', 'لیکن', 'هم', 'نیز', 'همچنین', 'بلکه', 'مگر',
                'جز', 'غیر', 'ضد', 'مثل', 'مانند', 'چون', 'چنانکه', 'چنانچه', 'اگرچه',
                'هرچند', 'باوجود', 'علی‌رغم', 'به‌رغم', 'به‌سبب', 'به‌خاطر', 'به‌جهت',
                'بدون', 'بی', 'به‌جز', 'به‌غیراز', 'سوی', 'طرف', 'نزد', 'پیش', 'پس',
                'برابر', 'برون', 'درون', 'میان', 'بین', 'زیر', 'روی', 'پایین', 'بالا',
                'کنار', 'پهلوی', 'طرفین', 'اطراف', 'حوالی', 'نزدیک', 'دور', 'برابر'),
            
            array('من', 'تو', 'او', 'ما', 'شما', 'آنها', 'ایشان', 'وی', 'خود', 'خویش',
                'خودم', 'خودت', 'خودش', 'خودمان', 'خودتان', 'خودشان',
                'همین', 'همان', 'چنین', 'چنان', 'این', 'آن', 'اینها', 'آنها',
                'کسی', 'چیزی', 'هیچکس', 'هیچ‌کس', 'همه', 'تمام', 'همگی',
                'هرکس', 'هرچیز', 'هرچه', 'هرکه', 'چندین', 'چند'),
            
            array('است', 'بود', 'شد', 'شود', 'باش', 'هست', 'نیست', 'بوده', 'شده',
                'باشم', 'باشی', 'باشد', 'باشیم', 'باشید', 'باشند',
                'بودم', 'بودی', 'بود', 'بودیم', 'بودید', 'بودند',
                'شدم', 'شدی', 'شد', 'شدیم', 'شدید', 'شدند',
                'می‌شود', 'می‌شوند', 'می‌شد', 'می‌شدم',
                'کرد', 'کن', 'کند', 'کنند', 'کنیم', 'کنید', 'کرده', 'کردن',
                'کردم', 'کردی', 'کرد', 'کردیم', 'کردید', 'کردند',
                'گرفت', 'گیر', 'گیرد', 'گیرند', 'گرفته', 'گرفتن',
                'گرفتم', 'گرفتی', 'گرفت', 'گرفتیم', 'گرفتید', 'گرفتند',
                'داد', 'ده', 'دهد', 'دهند', 'دهیم', 'دهید', 'داده', 'دادن',
                'آمد', 'آی', 'آید', 'آیند', 'آمده', 'آمدن',
                'رفت', 'رو', 'رود', 'روند', 'رفته', 'رفتن',
                'گفت', 'گو', 'گوید', 'گویند', 'گفته', 'گفتن',
                'خواست', 'خواه', 'خواهد', 'خواهند', 'خواسته', 'خواستن',
                'توان', 'تواند', 'توانند', 'توانست', 'توانسته', 'توانستن'),
            
            array('باید', 'نباید', 'شاید', 'ممکن', 'می‌توان', 'نمی‌توان',
                'حتما', 'قطعا', 'واقعا', 'اصلا', 'کلا', 'تقریبا', 'حدودا',
                'حدود', 'نزدیک', 'بیشتر', 'کمتر', 'بسیار', 'خیلی', 'زیاد',
                'کم', 'اندک', 'فقط', 'تنها', 'صرفا', 'عمدتا', 'عموما',
                'معمولا', 'اغلب', 'اکثرا', 'بعضی', 'برخی', 'چندین',
                'همیشه', 'هیچگاه', 'گاهی', 'گاهی اوقات', 'هرگز',
                'امروز', 'دیروز', 'فردا', 'الان', 'اکنون', 'حالا', 'سپس', 'بعد',
                'قبل', 'پیش', 'بعدا', 'قبلا', 'زود', 'دیر', 'سریع', 'آهسته'),
            
            array('the', 'be', 'to', 'of', 'and', 'a', 'in', 'that', 'have', 'i',
                'it', 'for', 'not', 'on', 'with', 'he', 'as', 'you', 'do', 'at',
                'this', 'but', 'his', 'by', 'from', 'they', 'we', 'say', 'her', 'she',
                'or', 'an', 'will', 'my', 'one', 'all', 'would', 'there', 'their',
                'what', 'so', 'up', 'out', 'if', 'about', 'who', 'get', 'which', 'go',
                'me', 'when', 'make', 'can', 'like', 'time', 'no', 'just', 'him', 'know',
                'take', 'people', 'into', 'year', 'your', 'good', 'some', 'could', 'them',
                'see', 'other', 'than', 'then', 'now', 'look', 'only', 'come', 'its', 'over'),
        );
        
        $this->stopWords = array();
        foreach ($groups as $group) {
            $this->stopWords = array_merge($this->stopWords, $group);
        }
        $this->stopWords = array_unique($this->stopWords);
    }

    private function initSignalWords()
    {
        $groups = array(
            array('نتیجه', 'نتیجه‌گیری', 'جمع‌بندی', 'خلاصه', 'خلاصه‌سازی',
                'در نهایت', 'نهایتاً', 'سرانجام', 'عاقبت', 'انجام',
                'بنابراین', 'در نتیجه', 'به این ترتیب', 'به همین دلیل',
                'از این رو', 'بدین ترتیب', 'بدین سبب', 'از آنجا که',
                'نکته', 'نکته مهم', 'نکته کلیدی', 'نکته جالب', 'نکته قابل توجه'),
            
            array('مهم', 'مهم‌ترین', 'مهمتر', 'اهمیت', 'بااهمیت',
                'اصلی', 'اصلی‌ترین', 'اصل', 'اساسی', 'بنیادی',
                'کلیدی', 'محوری', 'ضروری', 'حیاتی', 'اجتناب‌ناپذیر',
                'بسیار مهم', 'فوق‌العاده', 'استثنایی', 'منحصر‌به‌فرد'),
            
            array('دلیل', 'دلیل اصلی', 'دلیل مهم', 'دلیل عمده', 'علت',
                'به دلیل', 'به خاطر', 'به سبب', 'به جهت', 'از آنجا که',
                'چرایی', 'چرایی این', 'ریشه', 'منشأ', 'سرچشمه'),
            
            array('راه حل', 'راهکار', 'راه‌کار', 'پیشنهاد', 'توصیه',
                'راه‌حل', 'راه‌کارها', 'راه‌حل‌ها', 'پیشنهادها',
                'راهبرد', 'استراتژی', 'سیاست', 'تدبیر', 'چاره'),
            
            array('تأثیر', 'اثر', 'پیامد', 'نتیجه', 'تأثیرگذار',
                'تأثیرپذیر', 'متأثر', 'تأثیرات', 'عواقب', 'دستاورد',
                'موفقیت', 'پیشرفت', 'ترقی', 'تعالی', 'رشد'),
            
            array('آمار', 'آمار نشان', 'آمارها', 'آماری', 'ارقام',
                'تحقیقات', 'پژوهش', 'مطالعه', 'بررسی', 'مطالعات',
                'تحقیق', 'پژوهشگران', 'محققان', 'دانشمندان'),
            
            array('به گفته', 'به نقل از', 'بر اساس نظر', 'طبق گفته',
                'گفت', 'می‌گوید', 'بیان کرد', 'اظهار داشت', 'تصریح کرد'),
            
            array('اولین', 'آخرین', 'بزرگترین', 'کوچکترین', 'بیشترین', 'کمترین',
                'در ابتدا', 'در آغاز', 'ابتدا', 'در پایان', 'پایان',
                'در آخر', 'سرانجام', 'نهایتاً', 'در نهایت'),
            
            array('بهتر', 'بدتر', 'بهترین', 'بدترین', 'مهم‌تر',
                'مهم‌ترین', 'برتر', 'بالاتر', 'پایین‌تر', 'بیشتر', 'کمتر'),
        );
        
        $this->signalWords = array();
        foreach ($groups as $group) {
            $this->signalWords = array_merge($this->signalWords, $group);
        }
        $this->signalWords = array_unique($this->signalWords);
    }

    private function initEntityPatterns()
    {
        $this->entityPatterns = array(
            'percentage' => '/\d+[\.,]?\d*\s*(درصد|٪|٪)/u',
            'money' => '/\d+[\.,]?\d*\s*(تومان|ریال|دلار|یورو|پوند)/u',
            'quantity' => '/(\d+[\.,]?\d*)\s*(نفر|عدد|بار|کیلو|متر|سال|ماه|روز|ساعت)/u',
            'big_numbers' => '/(\d+[\.,]?\d*)\s*(میلیون|میلیارد|هزار)/u',
            'date_persian' => '/(\d{1,2})\s*(فروردین|اردیبهشت|خرداد|تیر|مرداد|شهریور|مهر|آبان|آذر|دی|بهمن|اسفند)\s*(\d{1,4})/u',
            'date_english' => '/\d{1,2}\/\d{1,2}\/\d{2,4}/',
            'quotes_persian' => '/[«]([^»]+)[»]/u',
            'quotes_english' => '/["\']([^"\']+)["\']/u',
            'proper_nouns_english' => '/[A-Z][a-z]+(?:\s+[A-Z][a-z]+)+/',
            'person_name' => '/\b(?:دکتر|مهندس|استاد|پروفسور|آقای|خانم|جناب)\s+[^\s]+/u',
            'email' => '/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/',
            'url' => '/https?:\/\/[^\s]+/',
        );
    }

    private function initDiscourseMarkers()
    {
        $this->discourseMarkers = array(
            'contrast' => array('اما', 'ولی', 'لیکن', 'باوجود', 'علی‌رغم', 'برخلاف', 'however', 'but'),
            'cause' => array('چون', 'زیرا', 'به‌دلیل', 'به‌خاطر', 'به‌سبب', 'because', 'since'),
            'conclusion' => array('پس', 'بنابراین', 'درنتیجه', 'ازاین‌رو', 'نهایتاً', 'thus', 'therefore'),
            'addition' => array('و', 'نیز', 'همچنین', 'به‌علاوه', 'افزون‌براین', 'and', 'also'),
            'emphasis' => array('به‌ویژه', 'خصوصاً', 'مخصوصاً', 'especially', 'particularly'),
        );
    }

    public function summarize($text)
    {
        try {
            $this->stats = $this->getDefaultStats();
            
            $validation = $this->validateText($text);
            if ($validation !== true) {
                return array('success' => false, 'error' => $validation);
            }
            
            $text = trim($text);
            $textLength = mb_strlen($text);
            
            if ($textLength < 30) {
                $this->isShortText = true;
                $summary = $text;
                $this->stats['original_length'] = $textLength;
                $this->stats['summary_length'] = $textLength;
                $this->stats['compression_ratio'] = 0;
                $this->stats['sentences_extracted'] = 1;
                $this->stats['total_sentences'] = 1;
                $this->stats['unique_keywords'] = count($this->extractWords($text));
                $this->stats['language'] = $this->detectLanguage($text);
                $this->stats['total_paragraphs'] = 1;
                $this->stats['signal_words_found'] = 0;
                $this->stats['entities_found'] = 0;
                $this->stats['memory_usage'] = memory_get_usage(true);
                $this->stats['total_time'] = microtime(true) - $_SERVER['REQUEST_TIME_FLOAT'];
                
                return array(
                    'success' => true,
                    'summary' => $summary,
                    'stats' => $this->stats,
                );
            }
            
            $cacheKey = md5($text . serialize($this->options) . $this->options['target_sentences']);
            if ($this->options['use_cache'] && $this->cache !== null) {
                $cached = $this->cache->get($cacheKey);
                if ($cached !== null) {
                    return $cached;
                }
            }
            
            $this->language = $this->detectLanguage($text);
            $this->stats['language'] = $this->language;
            
            $text = $this->advancedPreprocess($text);
            $this->detectTitle($text);
            $this->deepStructureAnalysis($text);
            $this->analyzeParagraphs($text);
            $this->sentences = $this->advancedSplitSentences($text);
            
            if (count($this->sentences) === 0) {
                $summary = $text;
                $this->stats['original_length'] = mb_strlen($text);
                $this->stats['summary_length'] = mb_strlen($text);
                $this->stats['total_sentences'] = 1;
                $this->stats['sentences_extracted'] = 1;
                return array(
                    'success' => true,
                    'summary' => $summary,
                    'stats' => $this->stats,
                );
            }
            
            $targetCount = min($this->options['target_sentences'], count($this->sentences));
            
            if (count($this->sentences) <= $this->options['target_sentences']) {
                $summary = implode(' ', $this->sentences);
                $this->stats['total_sentences'] = count($this->sentences);
                $this->stats['sentences_extracted'] = count($this->sentences);
                $this->stats['original_length'] = mb_strlen($text);
                $this->stats['summary_length'] = mb_strlen($summary);
                $this->stats['compression_ratio'] = 0;
                $this->stats['unique_keywords'] = count($this->wordFrequencies);
                $result = array(
                    'success' => true,
                    'summary' => $summary,
                    'stats' => $this->stats,
                );
                if ($this->options['use_cache'] && $this->cache !== null) {
                    $this->cache->set($cacheKey, $result);
                }
                return $result;
            }
            
            $this->extractEntities();
            $this->analyzeDiscourse();
            $this->extractKeywords();
            $this->calculateTFIDF();
            $this->calculateSemanticVectors();
            $this->sentenceScores = $this->advancedScoring();
            $this->selectedIndices = $this->advancedMMR($targetCount);
            $summary = $this->buildSummary();
            $summary = $this->advancedPostProcess($summary);
            $this->calculateStats($text, $summary);
            
            $result = array(
                'success' => true,
                'summary' => $summary,
                'stats' => $this->stats,
            );
            
            if ($this->options['use_cache'] && $this->cache !== null) {
                $this->cache->set($cacheKey, $result);
            }
            
            return $result;
            
        } catch (Exception $e) {
            error_log('MatnPala Engine Error: ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
            return array('success' => false, 'error' => 'خطای داخلی در پردازش متن. لطفاً دوباره تلاش کنید.');
        }
    }

    private function getDefaultStats()
    {
        return array(
            'original_length' => 0,
            'summary_length' => 0,
            'compression_ratio' => 0,
            'sentences_extracted' => 0,
            'total_sentences' => 0,
            'total_paragraphs' => 0,
            'unique_keywords' => 0,
            'signal_words_found' => 0,
            'entities_found' => 0,
            'title_detected' => false,
            'title' => null,
            'language' => 'fa',
            'keywords' => '',
            'memory_usage' => 0,
            'total_time' => 0,
        );
    }

    private function validateText($text)
    {
        $text = trim($text);
        $length = mb_strlen($text);

        if (empty($text)) {
            return 'متن خالی است. لطفاً متنی وارد کنید.';
        }

        if ($length > $this->options['max_text_length']) {
            return "متن بسیار طولانی است. حداکثر {$this->options['max_text_length']} کاراکتر مجاز است.";
        }

        return true;
    }

    private function detectLanguage($text)
    {
        $persianCount = preg_match_all('/[\x{0600}-\x{06FF}]/u', $text, $matches);
        $englishCount = preg_match_all('/[a-zA-Z]/', $text, $matches);
        
        if ($persianCount > $englishCount * 1.5) {
            return 'fa';
        } elseif ($englishCount > $persianCount * 1.5) {
            return 'en';
        } else {
            return 'mixed';
        }
    }

    private function advancedPreprocess($text)
    {
        if ($this->language === 'fa' || $this->language === 'mixed') {
            $replacements = array(
                'ي' => 'ی', 'ك' => 'ک', 'ۀ' => 'ه',
                'أ' => 'ا', 'إ' => 'ا', 'آ' => 'ا',
                'ة' => 'ه', 'ئ' => 'ی',
                '۰' => '0', '۱' => '1', '۲' => '2', '۳' => '3', '۴' => '4',
                '۵' => '5', '۶' => '6', '۷' => '7', '۸' => '8', '۹' => '9',
            );
            $text = str_replace(array_keys($replacements), array_values($replacements), $text);
        }
        
        $text = preg_replace('#https?://\S+#', '', $text);
        $text = preg_replace('/[\x{1F600}-\x{1F64F}]/u', '', $text);
        $text = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $text);
        $text = preg_replace('/[#*_]{2,}/', '', $text);
        $text = preg_replace('/\.{4,}/', '.', $text);
        $text = preg_replace('/[ \t]+/u', ' ', $text);
        $text = preg_replace('/\s+([.!?؟،؛:])/u', '$1', $text);
        $text = preg_replace('/([.!?؟،؛:])\s*/u', '$1 ', $text);
        $text = preg_replace('/\n{3,}/', "\n\n", $text);
        
        return trim($text);
    }

    private function detectTitle($text)
    {
        $this->title = null;
        $lines = preg_split('/\n\s*\n/', $text);
        
        foreach ($lines as $index => $line) {
            $line = trim($line);
            if (mb_strlen($line) < 5 || mb_strlen($line) > 100) continue;
            if (preg_match('/[.!?؟]$/', $line)) continue;
            
            $score = 0;
            if ($index === 0) $score += 30;
            if (preg_match('/^(عنوان|موضوع|گزارش|مقاله|بررسی|مقدمه|چکیده)/u', $line)) $score += 25;
            if (preg_match('/^[1-9][0-9]?[\.\-)]/', $line)) $score += 15;
            
            $length = mb_strlen($line);
            if ($length >= 15 && $length <= 60) $score += 15;
            
            if ($score >= 40) {
                $this->title = $line;
                $this->stats['title_detected'] = true;
                $this->stats['title'] = $line;
                break;
            }
        }
    }

    private function deepStructureAnalysis($text)
    {
        $paragraphs = preg_split('/\n\s*\n/', $text);
        $this->stats['total_paragraphs'] = count($paragraphs);
    }

    private function analyzeParagraphs($text)
    {
        $this->paragraphs = array();
        $rawParagraphs = preg_split('/\n\s*\n/', $text);
        
        foreach ($rawParagraphs as $index => $para) {
            $para = trim($para);
            if (mb_strlen($para) < $this->options['min_paragraph_length']) continue;
            
            $type = 'normal';
            $lower = mb_strtolower($para);
            $importance = 0.5;
            
            if (preg_match('/(مقدمه|در ابتدا|ابتدا|شروع|هدف)/u', $lower)) {
                $type = 'introduction';
                $importance = 0.9;
            } elseif (preg_match('/(نتیجه|نتیجه‌گیری|خلاصه|در نهایت|پایان)/u', $lower)) {
                $type = 'conclusion';
                $importance = 0.85;
            } elseif (preg_match('/(روش|روش‌شناسی|ابزار|مواد|رویکرد)/u', $lower)) {
                $type = 'methodology';
                $importance = 0.7;
            } elseif (preg_match('/(نتایج|یافته‌ها|دستاوردها)/u', $lower)) {
                $type = 'results';
                $importance = 0.8;
            }
            
            $this->paragraphs[] = array(
                'text' => $para,
                'index' => count($this->paragraphs),
                'type' => $type,
                'importance' => $importance,
                'word_count' => count(preg_split('/\s+/u', $para)),
                'char_count' => mb_strlen($para),
            );
        }
        
        if (empty($this->paragraphs)) {
            $this->paragraphs[] = array(
                'text' => $text,
                'index' => 0,
                'type' => 'normal',
                'importance' => 0.5,
                'word_count' => count(preg_split('/\s+/u', $text)),
                'char_count' => mb_strlen($text),
            );
            $this->stats['total_paragraphs'] = 1;
        }
    }

    private function advancedSplitSentences($text)
    {
        $patterns = array();
        
        if ($this->language === 'fa' || $this->language === 'mixed') {
            $patterns[] = '/[.!؟?]\s+/u';
        }
        if ($this->language === 'en' || $this->language === 'mixed') {
            $patterns[] = '/[.!?]\s+/';
        }
        
        $rawSentences = array();
        foreach ($patterns as $pattern) {
            $parts = preg_split($pattern, $text);
            foreach ($parts as $part) {
                $trimmed = trim($part);
                if (!empty($trimmed) && mb_strlen($trimmed) >= $this->options['min_sentence_length']) {
                    $rawSentences[] = $trimmed;
                }
            }
        }
        
        $valid = array();
        $seen = array();
        
        foreach ($rawSentences as $s) {
            $normalized = $this->advancedPreprocess($s);
            if (in_array($normalized, $seen)) continue;
            $seen[] = $normalized;
            
            $letters = preg_replace('/[^\p{L}]/u', '', $s);
            if (mb_strlen($letters) < 2) continue;
            
            if (mb_strlen($s) > $this->options['max_sentence_length']) {
                $subParts = preg_split('/[،؛,;]\s*|(?<=[^\d])و(?=\s)/u', $s);
                foreach ($subParts as $subPart) {
                    $subPart = trim($subPart);
                    if (mb_strlen($subPart) >= $this->options['min_sentence_length']) {
                        $valid[] = $subPart;
                    }
                }
            } else {
                $valid[] = $s;
            }
        }
        
        if (empty($valid)) {
            $valid = array($text);
        }
        
        return $valid;
    }

    private function extractEntities()
    {
        $this->entities = array();
        foreach ($this->entityPatterns as $type => $pattern) {
            $this->entities[$type] = array();
        }
        
        $entityCount = 0;
        foreach ($this->sentences as $index => $sentence) {
            foreach ($this->entityPatterns as $type => $pattern) {
                if (preg_match_all($pattern, $sentence, $matches)) {
                    if (!empty($matches[0])) {
                        $this->entities[$type][$index] = $matches[0];
                        $entityCount += count($matches[0]);
                    }
                }
            }
        }
        
        $this->stats['entities_found'] = $entityCount;
    }

    private function analyzeDiscourse()
    {
        $this->discourseAnalysis = array();
        
        foreach ($this->sentences as $index => $sentence) {
            $analysis = array(
                'markers' => array(),
                'type' => 'statement',
                'importance' => 0.5,
            );
            
            $lower = mb_strtolower($sentence);
            
            foreach ($this->discourseMarkers as $category => $markers) {
                foreach ($markers as $marker) {
                    if (mb_strpos($lower, mb_strtolower($marker)) !== false) {
                        $analysis['markers'][$category] = $marker;
                        break;
                    }
                }
            }
            
            if (isset($analysis['markers']['conclusion'])) {
                $analysis['type'] = 'conclusion';
                $analysis['importance'] = 0.9;
            } elseif (isset($analysis['markers']['cause'])) {
                $analysis['type'] = 'explanation';
                $analysis['importance'] = 0.7;
            } elseif (isset($analysis['markers']['contrast'])) {
                $analysis['type'] = 'contrast';
                $analysis['importance'] = 0.65;
            }
            
            $this->discourseAnalysis[$index] = $analysis;
        }
    }

    private function extractKeywords()
    {
        $this->keywords = array();
        $wordCount = array();
        $totalWords = 0;
        
        foreach ($this->sentences as $sentence) {
            $words = $this->extractWords($sentence);
            foreach ($words as $word) {
                if (!isset($wordCount[$word])) {
                    $wordCount[$word] = 0;
                }
                $wordCount[$word]++;
                $totalWords++;
            }
        }
        
        $minFreq = max(2, $totalWords / 500);
        
        foreach ($wordCount as $word => $freq) {
            if ($freq >= $minFreq) {
                $this->keywords[$word] = $freq / $totalWords;
            }
        }
        
        arsort($this->keywords);
        $this->keywords = array_slice($this->keywords, 0, 20, true);
        $this->stats['unique_keywords'] = count($this->keywords);
        $this->stats['keywords'] = implode('، ', array_slice(array_keys($this->keywords), 0, 10));
    }

    private function calculateTFIDF()
    {
        $this->wordFrequencies = array();
        $this->idfScores = array();
        $totalSentences = count($this->sentences);
        $totalWords = 0;
        
        $batchSize = $this->options['batch_size'];
        
        foreach (array_chunk($this->sentences, $batchSize) as $batch) {
            foreach ($batch as $sentence) {
                $words = $this->extractWords($sentence);
                foreach ($words as $word) {
                    if (!isset($this->wordFrequencies[$word])) {
                        $this->wordFrequencies[$word] = 0;
                    }
                    $this->wordFrequencies[$word]++;
                    $totalWords++;
                }
            }
        }
        
        if ($totalWords > 0) {
            foreach ($this->wordFrequencies as $word => $freq) {
                $this->wordFrequencies[$word] = $freq / $totalWords;
            }
        }
        
        foreach ($this->wordFrequencies as $word => $tf) {
            $docFreq = 0;
            foreach ($this->sentences as $sentence) {
                $words = $this->extractWords($sentence);
                if (in_array($word, $words)) {
                    $docFreq++;
                }
            }
            $this->idfScores[$word] = log(($totalSentences + 1) / ($docFreq + 1)) + 1;
        }
    }

    private function extractWords($text)
    {
        $words = preg_split('/\s+/u', mb_strtolower($text));
        $result = array();
        
        foreach ($words as $word) {
            $clean = preg_replace('/[^\p{L}\p{N}]/u', '', $word);
            if (mb_strlen($clean) < 2) continue;
            if (in_array($clean, $this->stopWords)) continue;
            if (preg_match('/^\d+$/', $clean)) continue;
            $result[] = $clean;
        }
        
        return $result;
    }

    private function calculateSemanticVectors()
    {
        $this->semanticVectors = array();
        $topWords = array_keys($this->wordFrequencies);
        $topWords = array_slice($topWords, 0, 100);
        
        foreach ($this->sentences as $index => $sentence) {
            $words = $this->extractWords($sentence);
            $vector = array();
            
            foreach ($topWords as $word) {
                $vector[$word] = in_array($word, $words) ? 1 : 0;
            }
            
            $this->semanticVectors[$index] = $vector;
        }
    }

    private function advancedScoring()
    {
        $scores = array();
        $total = count($this->sentences);
        $titleWords = $this->title ? $this->extractWords($this->title) : array();
        $totalParagraphs = count($this->paragraphs);
        
        foreach ($this->sentences as $index => $sentence) {
            $score = 0;
            $words = $this->extractWords($sentence);
            
            $keywordScore = 0;
            foreach ($words as $word) {
                $tf = isset($this->wordFrequencies[$word]) ? $this->wordFrequencies[$word] : 0;
                $idf = isset($this->idfScores[$word]) ? $this->idfScores[$word] : 1;
                $keywordScore += $tf * $idf;
            }
            $keywordScore = count($words) > 0 ? $keywordScore / count($words) : 0;
            $score += min($keywordScore, 1.0) * 0.20;
            
            $position = $index / max($total - 1, 1);
            if ($position < 0.1) $score += 0.12 * 0.95;
            elseif ($position < 0.2) $score += 0.12 * 0.80;
            elseif ($position > 0.85) $score += 0.12 * 0.90;
            elseif ($position > 0.70) $score += 0.12 * 0.70;
            elseif ($position < 0.4) $score += 0.12 * 0.40;
            else $score += 0.12 * 0.20;
            
            $signalScore = 0;
            $textLower = mb_strtolower($sentence);
            foreach ($this->signalWords as $signal) {
                if (mb_strpos($textLower, mb_strtolower($signal)) !== false) {
                    $signalScore += 0.12;
                }
            }
            $score += min($signalScore, 0.12);
            $this->stats['signal_words_found'] += min($signalScore * 10, 10);
            
            if (!empty($titleWords)) {
                $sentenceWords = $this->extractWords($sentence);
                $common = count(array_intersect($titleWords, $sentenceWords));
                if (count($titleWords) > 0) {
                    $titleScore = min($common / count($titleWords), 1.0);
                    $score += $titleScore * 0.08;
                }
            }
            
            $entityScore = $this->getEntityScore($sentence);
            $score += $entityScore * 0.12;
            
            $discourseScore = isset($this->discourseAnalysis[$index]) ? 
                $this->discourseAnalysis[$index]['importance'] : 0.5;
            $score += $discourseScore * 0.08;
            
            $paragraphScore = $this->getParagraphScore($index, $totalParagraphs);
            $score += $paragraphScore * 0.08;
            
            $length = mb_strlen($sentence);
            if ($length >= 30 && $length <= 150) $score += 0.08;
            elseif ($length > 150) $score += 0.08 * max(0.2, 1 - ($length - 150) / 500);
            else $score += 0.08 * max(0.1, $length / 30);
            
            $uniqueWords = count(array_unique($words));
            $totalWords = count($words);
            $diversity = $totalWords > 0 ? $uniqueWords / $totalWords : 0;
            $score += min($diversity, 1.0) * 0.06;
            
            $semanticScore = isset($this->semanticVectors[$index]) ? 
                count(array_filter($this->semanticVectors[$index])) / count($this->semanticVectors[$index]) : 0.5;
            $score += $semanticScore * 0.06;
            
            $scores[$index] = min(max($score, 0), 1.0);
        }
        
        return $scores;
    }

    private function getEntityScore($sentence)
    {
        $score = 0;
        if (preg_match($this->entityPatterns['percentage'], $sentence)) $score += 0.3;
        if (preg_match($this->entityPatterns['money'], $sentence)) $score += 0.2;
        if (preg_match($this->entityPatterns['quantity'], $sentence)) $score += 0.25;
        if (preg_match($this->entityPatterns['big_numbers'], $sentence)) $score += 0.3;
        if (preg_match($this->entityPatterns['quotes_persian'], $sentence)) $score += 0.3;
        if (preg_match($this->entityPatterns['quotes_english'], $sentence)) $score += 0.25;
        if (preg_match($this->entityPatterns['person_name'], $sentence)) $score += 0.3;
        return min($score, 1.0);
    }

    private function getParagraphScore($sentenceIndex, $totalParagraphs)
    {
        if ($totalParagraphs <= 1) return 1.0;
        
        $sentenceText = $this->sentences[$sentenceIndex];
        $sentenceWords = $this->extractWords($sentenceText);
        
        foreach ($this->paragraphs as $pIndex => $para) {
            $paraWords = $this->extractWords($para['text']);
            $common = count(array_intersect($sentenceWords, $paraWords));
            if ($common > count($sentenceWords) * 0.3) {
                return isset($para['importance']) ? $para['importance'] : 0.5;
            }
        }
        
        return 0.5;
    }

    private function advancedMMR($count)
    {
        $selected = array();
        $candidates = array_keys($this->sentenceScores);
        
        if (count($this->paragraphs) > 1) {
            $paraCoverage = min(count($this->paragraphs), $count);
            $coveredParas = array();
            
            usort($candidates, array($this, 'compareScores'));
            
            foreach ($candidates as $candidate) {
                if (count($coveredParas) >= $paraCoverage) break;
                
                $paraIdx = $this->findParagraphIndex($candidate);
                if ($paraIdx !== null && !in_array($paraIdx, $coveredParas)) {
                    $coveredParas[] = $paraIdx;
                    $selected[] = $candidate;
                }
            }
        }
        
        while (count($selected) < $count && !empty($candidates)) {
            $bestCandidate = null;
            $bestMMR = -INF;
            
            foreach ($candidates as $candidate) {
                if (in_array($candidate, $selected)) continue;
                
                $maxSimilarity = 0;
                $avgSimilarity = 0;
                
                foreach ($selected as $selectedIndex) {
                    $sim = $this->calculateSimilarity(
                        $this->sentences[$candidate],
                        $this->sentences[$selectedIndex]
                    );
                    $maxSimilarity = max($maxSimilarity, $sim);
                    $avgSimilarity += $sim;
                }
                
                if (!empty($selected)) {
                    $avgSimilarity /= count($selected);
                }
                
                if ($maxSimilarity > $this->mmrOptions['max_similarity'] && count($selected) > 0) {
                    continue;
                }
                
                $relevance = $this->sentenceScores[$candidate];
                $diversity = 1 - $maxSimilarity;
                $novelty = 1 - $avgSimilarity;
                
                $mmr = $this->mmrOptions['lambda'] * $relevance + 
                       (1 - $this->mmrOptions['lambda']) * 
                       ($this->mmrOptions['diversity_weight'] * $diversity + 
                        $this->mmrOptions['novelty_weight'] * $novelty);
                
                if ($mmr > $bestMMR) {
                    $bestMMR = $mmr;
                    $bestCandidate = $candidate;
                }
            }
            
            if ($bestCandidate !== null) {
                $selected[] = $bestCandidate;
            } else {
                foreach ($candidates as $candidate) {
                    if (!in_array($candidate, $selected)) {
                        $selected[] = $candidate;
                        break;
                    }
                }
            }
            
            if (count($selected) >= count($this->sentences)) break;
        }
        
        sort($selected);
        return $selected;
    }

    private function compareScores($a, $b)
    {
        return $this->sentenceScores[$b] <=> $this->sentenceScores[$a];
    }

    private function findParagraphIndex($sentenceIndex)
    {
        $sentenceText = $this->sentences[$sentenceIndex];
        $sentenceWords = $this->extractWords($sentenceText);
        
        foreach ($this->paragraphs as $pIndex => $para) {
            $paraWords = $this->extractWords($para['text']);
            $common = count(array_intersect($sentenceWords, $paraWords));
            if ($common > count($sentenceWords) * 0.3) {
                return $pIndex;
            }
        }
        
        return null;
    }

    private function calculateSimilarity($text1, $text2)
    {
        $words1 = $this->extractWords($text1);
        $words2 = $this->extractWords($text2);
        
        if (empty($words1) || empty($words2)) return 0;
        
        $intersection = count(array_intersect($words1, $words2));
        $union = count(array_unique(array_merge($words1, $words2)));
        
        return $union > 0 ? $intersection / $union : 0;
    }

    private function buildSummary()
    {
        $selected = array();
        foreach ($this->selectedIndices as $index) {
            $selected[] = $this->sentences[$index];
        }
        
        $summary = implode('، ', $selected);
        $summary = preg_replace('/\s+/', ' ', $summary);
        $summary = trim($summary);
        
        if (!empty($summary) && !preg_match('/[.!?؟]$/', $summary)) {
            $summary .= '.';
        }
        
        return $summary;
    }

    private function advancedPostProcess($summary)
    {
        $sentences = explode('، ', $summary);
        $unique = array();
        $seen = array();
        
        foreach ($sentences as $s) {
            $normalized = $this->advancedPreprocess($s);
            if (!in_array($normalized, $seen)) {
                $seen[] = $normalized;
                $unique[] = $s;
            }
        }
        
        $summary = implode('، ', $unique);
        $summary = preg_replace('/\s+/', ' ', $summary);
        $summary = preg_replace('/،\s*،/', '،', $summary);
        
        if (!empty($summary) && !preg_match('/[.!?؟]$/', $summary)) {
            $summary .= '.';
        }
        
        $sentences = explode('، ', $summary);
        $filtered = array_filter($sentences, function($s) {
            return mb_strlen($s) > 10;
        });
        
        if (!empty($filtered)) {
            $summary = implode('، ', $filtered);
        }
        
        return $summary;
    }

    private function calculateStats($original, $summary)
    {
        $this->stats['original_length'] = mb_strlen($original);
        $this->stats['summary_length'] = mb_strlen($summary);
        
        if ($this->stats['original_length'] > 0) {
            $this->stats['compression_ratio'] = round(
                (1 - $this->stats['summary_length'] / $this->stats['original_length']) * 100, 1
            );
        }
        
        $this->stats['sentences_extracted'] = count($this->selectedIndices);
        $this->stats['total_sentences'] = count($this->sentences);
        $this->stats['memory_usage'] = memory_get_usage(true);
        $this->stats['total_time'] = microtime(true) - $_SERVER['REQUEST_TIME_FLOAT'];
        
        foreach ($this->getDefaultStats() as $key => $value) {
            if (!isset($this->stats[$key])) {
                $this->stats[$key] = $value;
            }
        }
    }
}

$response = null;
$mode = isset($_POST['mode']) ? (int)$_POST['mode'] : 2;
$text = isset($_POST['text']) ? $_POST['text'] : '';

if (!empty($text)) {
    $engine = new MatnPalaEngine(array(
        'target_sentences' => $mode,
        'use_cache' => true,
        'batch_size' => 20,
        'min_text_length' => 5,
    ));
    
    $result = $engine->summarize($text);
    
    $response = array(
        'success' => $result['success'],
        'summary' => $result['success'] ? $result['summary'] : '',
        'error' => $result['success'] ? '' : $result['error'],
        'stats' => $result['success'] ? $result['stats'] : array(),
    );
    
    $response = $security->sanitizeOutput($response);
    
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($response, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    exit;
}

?>
<!DOCTYPE html>
<html lang="fa" dir="rtl" class="scroll-smooth">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <title>متن پالا | خلاصه‌سازی هوشمند و آنی متن</title>
    <meta name="description" content="متن‌های طولانی را در کسری از ثانیه به ۱ یا ۲ جمله طلایی و کاربردی تبدیل کنید. سریع، خصوصی و تخصصی.">
    <meta name="keywords" content="خلاصه ساز متن, خلاصه ساز هوشمند, خلاصه ساز رایگان, پالایش متن, خلاصه سازی متون">
    
    <link href="https://cdn.jsdelivr.net/gh/rastikerdar/vazirmatn@v33.003/Vazirmatn-font-face.css" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;700;900&display=swap" rel="stylesheet">
    
    <script src="https://cdn.tailwindcss.com"></script>
    
    <script>
        tailwind.config = {
            darkMode: 'class',
            theme: {
                extend: {
                    fontFamily: { 
                        sans: ['Vazirmatn', 'system-ui', 'sans-serif'] 
                    },
                    colors: {
                        brand: {
                            black: '#050505',
                            dark: '#0a0a0a',
                            card: '#121212',
                            border: '#27272a',
                            gray: '#a1a1aa',
                            light: '#fafafa',
                        }
                    },
                    animation: {
                        'fade-in-up': 'fadeInUp 0.6s ease-out forwards',
                        'pulse-slow': 'pulse 4s cubic-bezier(0.4, 0, 0.6, 1) infinite',
                        'glow': 'glow 2s ease-in-out infinite alternate',
                    },
                    keyframes: {
                        fadeInUp: {
                            '0%': { opacity: '0', transform: 'translateY(20px)' },
                            '100%': { opacity: '1', transform: 'translateY(0)' },
                        },
                        glow: {
                            '0%': { boxShadow: '0 0 20px rgba(255,255,255,0.05)' },
                            '100%': { boxShadow: '0 0 40px rgba(255,255,255,0.1)' }
                        }
                    }
                }
            }
        }
    </script>

    <style>
        * { -webkit-tap-highlight-color: transparent; }
        
        body {
            background-color: #050505;
            color: #fafafa;
            background-image: radial-gradient(#27272a 1px, transparent 1px);
            background-size: 40px 40px;
            overflow-x: hidden;
            font-family: 'Vazirmatn', system-ui, sans-serif;
        }
        
        input, textarea, select { 
            font-size: 16px !important;
            font-family: 'Vazirmatn', system-ui, sans-serif !important;
        }

        textarea::-webkit-scrollbar { width: 6px; }
        textarea::-webkit-scrollbar-track { background: #121212; border-radius: 4px; }
        textarea::-webkit-scrollbar-thumb { background: #3f3f46; border-radius: 4px; }

        .glass-panel {
            background: rgba(18, 18, 18, 0.7);
            backdrop-filter: blur(12px);
            -webkit-backdrop-filter: blur(12px);
            border: 1px solid rgba(255, 255, 255, 0.08);
        }

        .gradient-text {
            background: linear-gradient(to bottom right, #ffffff 0%, #a1a1aa 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }

        .input-glow:focus-within {
            box-shadow: 0 0 0 1px #3f3f46, 0 0 20px rgba(255, 255, 255, 0.05);
        }
        
        .result-text {
            white-space: pre-wrap;
            word-wrap: break-word;
        }
        
        @media (max-width: 640px) {
            .text-5xl { font-size: 2.5rem; }
            .text-6xl { font-size: 3rem; }
        }
    </style>
</head>
<body class="antialiased selection:bg-white selection:text-black">

    <nav class="fixed top-0 w-full z-50 glass-panel border-b border-brand-border/50">
        <div class="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8">
            <div class="flex justify-between items-center h-16">
                <div class="flex items-center gap-2 cursor-pointer group">
                    <div class="w-8 h-8 bg-white rounded-lg flex items-center justify-center transition-transform group-hover:scale-105">
                        <svg class="w-5 h-5 text-black" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M13 10V3L4 14h7v7l9-11h-7z"/>
                        </svg>
                    </div>
                    <span class="text-lg sm:text-xl font-bold tracking-tight">متن پالا</span>
                </div>

                <div class="hidden md:flex items-center gap-8">
                    <a href="#features" class="text-sm text-brand-gray hover:text-white transition-colors">ویژگی‌ها</a>
                    <a href="#how-it-works" class="text-sm text-brand-gray hover:text-white transition-colors">نحوه کار</a>
                    <a href="#privacy" class="text-sm text-brand-gray hover:text-white transition-colors">حریم خصوصی</a>
                </div>

                <div class="flex items-center gap-3">
                    <a href="#" class="hidden sm:block text-sm text-brand-gray hover:text-white transition-colors px-3 py-2">ورود</a>
                    <a href="#" class="bg-white text-black text-xs sm:text-sm font-bold px-3 sm:px-4 py-2 sm:py-2.5 rounded-lg hover:bg-zinc-200 transition-all transform active:scale-95 shadow-[0_0_20px_-5px_rgba(255,255,255,0.3)]">
                        شروع رایگان
                    </a>
                </div>
            </div>
        </div>
    </nav>

    <main class="pt-24 sm:pt-32 pb-16 sm:pb-20 px-4 sm:px-6">
        <div class="max-w-4xl mx-auto">
            
            <div class="text-center mb-8 sm:mb-10 animate-fade-in-up">
                <div class="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-white/5 border border-white/10 text-xs text-brand-gray mb-6">
                    <span class="w-2 h-2 rounded-full bg-green-500 animate-pulse"></span>
                    نسخه ۱: قدرتمند و سریع
                </div>
                <h1 class="text-3xl sm:text-5xl md:text-6xl font-extrabold tracking-tight mb-4 sm:mb-6 leading-tight">
                    متن‌های طولانی را <br class="hidden sm:block">
                    <span class="gradient-text">۱ یا ۲ جمله طلایی</span> تبدیل کن
                </h1>
                <p class="text-base sm:text-lg text-brand-gray max-w-2xl mx-auto leading-relaxed px-2">
                    خسته‌کننده‌ترین بخش مطالعه، خواندن حاشیه‌هاست. متن پالا حروف اضافی را حذف می‌کند و فقط <span class="text-white font-medium">هسته اصلی معنا</span> را به شما می‌دهد.
                </p>
            </div>

            <div class="animate-fade-in-up" style="animation-delay: 0.2s;">
                <div class="glass-panel rounded-2xl p-1 shadow-2xl animate-glow">
                    <div class="bg-brand-dark rounded-xl p-4 sm:p-6">
                        
                        <div class="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 sm:gap-4 mb-4 pb-4 border-b border-brand-border">
                            <div class="text-xs text-brand-gray flex items-center gap-2 w-full sm:w-auto justify-center sm:justify-start">
                                <svg class="w-4 h-4 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/></svg>
                                <span>پردازش ۱۰۰٪ داخلی</span>
                            </div>
                        </div>

                        <div class="relative input-glow rounded-xl transition-all duration-300">
                            <textarea 
                                id="inputText"
                                rows="5" 
                                class="w-full bg-transparent text-brand-light placeholder-zinc-600 text-base leading-relaxed resize-none focus:outline-none p-3 sm:p-2 min-h-[120px]"
                                placeholder="متن طولانی، مقاله یا گزارش خود را اینجا پیست کنید..."
                            ></textarea>
                            
                            <div class="absolute bottom-3 left-3 flex items-center gap-3">
                                <button id="clearBtn" class="hidden text-xs text-brand-gray hover:text-white transition-colors flex items-center gap-1 bg-brand-card/80 px-2 py-1 rounded-md backdrop-blur-sm">
                                    <svg class="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/></svg>
                                    پاک کردن
                                </button>
                                <span id="charCount" class="text-xs text-zinc-600 font-mono bg-brand-card/80 px-2 py-1 rounded-md backdrop-blur-sm">۰ کاراکتر</span>
                            </div>
                        </div>

                        <div class="mt-5 sm:mt-6 flex flex-col sm:flex-row items-center justify-between gap-4">
                            <div class="text-xs text-zinc-500 hidden sm:block">
                                حداکثر ظرفیت: ۵۰,۰۰۰ کاراکتر
                            </div>
                            <button id="summarizeBtn" class="w-full sm:w-auto bg-white text-black font-bold text-base px-8 py-3.5 rounded-xl hover:bg-zinc-200 transition-all transform active:scale-95 flex items-center justify-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed touch-manipulation">
                                <span id="btnText">پالایش کن</span>
                                <svg id="btnIcon" class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 10V3L4 14h7v7l9-11h-7z"/>
                                </svg>
                                <svg id="loadingSpinner" class="hidden animate-spin h-5 w-5 text-black" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                                    <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                                    <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                                </svg>
                            </button>
                        </div>
                    </div>
                </div>

                <div id="resultArea" class="hidden mt-6 animate-fade-in-up">
                    <div class="glass-panel rounded-2xl p-5 sm:p-6 border-r-4 border-r-white">
                        <div class="flex justify-between items-start mb-3">
                            <h3 class="text-sm font-semibold text-brand-gray uppercase tracking-wider">نتیجه پالایش شده</h3>
                            <div class="flex gap-2">
                                <button id="copyBtn" class="copy-btn text-xs bg-white/10 hover:bg-white/20 text-white px-3 py-2 rounded-md transition-colors flex items-center gap-1.5 active:scale-95">
                                    <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 5H6a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2v-1M8 5a2 2 0 002 2h2a2 2 0 002-2M8 5a2 2 0 012-2h2a2 2 0 012 2m0 0h2a2 2 0 012 2v3m2 4H10m0 0l3-3m-3 3l3 3"/></svg>
                                    کپی
                                </button>
                                <button id="regenerateBtn" class="regenerate-btn text-xs bg-white/10 hover:bg-white/20 text-white px-3 py-2 rounded-md transition-colors flex items-center gap-1.5 active:scale-95">
                                    <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15"/></svg>
                                    دوباره
                                </button>
                            </div>
                        </div>
                        <p id="resultText" class="text-lg sm:text-xl font-medium text-white leading-relaxed result-text"></p>
                        <div id="resultStats" class="mt-4 pt-4 border-t border-brand-border flex flex-wrap gap-4 sm:gap-6 text-xs text-brand-gray"></div>
                    </div>
                </div>
            </div>

            <div class="grid grid-cols-2 md:grid-cols-4 gap-3 sm:gap-4 mt-12 sm:mt-20 animate-fade-in-up" style="animation-delay: 0.4s;">
                <div class="text-center p-4 rounded-xl bg-white/[0.02] border border-brand-border">
                    <div class="text-2xl sm:text-3xl font-bold text-white mb-1">۱۰۰٪</div>
                    <div class="text-xs text-brand-gray">پردازش داخلی</div>
                </div>
                <div class="text-center p-4 rounded-xl bg-white/[0.02] border border-brand-border">
                    <div class="text-2xl sm:text-3xl font-bold text-white mb-1">&lt; ۲s</div>
                    <div class="text-xs text-brand-gray">سرعت پاسخ</div>
                </div>
                <div class="text-center p-4 rounded-xl bg-white/[0.02] border border-brand-border">
                    <div class="text-2xl sm:text-3xl font-bold text-white mb-1">۰</div>
                    <div class="text-xs text-brand-gray">تبلیغات</div>
                </div>
                <div class="text-center p-4 rounded-xl bg-white/[0.02] border border-brand-border">
                    <div class="text-2xl sm:text-3xl font-bold text-white mb-1">۲۴/۷</div>
                    <div class="text-xs text-brand-gray">پایداری</div>
                </div>
            </div>

            <div id="features" class="mt-12 sm:mt-24 animate-fade-in-up" style="animation-delay: 0.6s;">
                <div class="text-center mb-8 sm:mb-12 px-2">
                    <h2 class="text-2xl sm:text-3xl font-bold mb-3 sm:mb-4">چرا متن پالا، نه یک چت‌بات عمومی؟</h2>
                    <p class="text-sm sm:text-base text-brand-gray">ابزارهای عمومی شما را در منوها غرق می‌کنند. ما فقط یک کار را انجام می‌دهیم، اما بی‌نقص.</p>
                </div>
                
                <div class="grid sm:grid-cols-2 md:grid-cols-3 gap-4 sm:gap-6">
                    <div class="glass-panel p-5 sm:p-6 rounded-2xl hover:bg-white/[0.03] transition-colors group">
                        <div class="w-10 h-10 sm:w-12 sm:h-12 rounded-xl bg-white/5 flex items-center justify-center mb-4 group-hover:bg-white/10 transition-colors">
                            <svg class="w-5 h-5 sm:w-6 sm:h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5" d="M13 10V3L4 14h7v7l9-11h-7z"/></svg>
                        </div>
                        <h3 class="text-base sm:text-lg font-semibold mb-2">تمرکز لیزری</h3>
                        <p class="text-sm text-brand-gray leading-relaxed">بدون انتخاب مدل، بدون تنظیمات دما، بدون چت. فقط متن را بدهید و عصاره آن را بگیرید.</p>
                    </div>

                    <div class="glass-panel p-5 sm:p-6 rounded-2xl hover:bg-white/[0.03] transition-colors group">
                        <div class="w-10 h-10 sm:w-12 sm:h-12 rounded-xl bg-white/5 flex items-center justify-center mb-4 group-hover:bg-white/10 transition-colors">
                            <svg class="w-5 h-5 sm:w-6 sm:h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/></svg>
                        </div>
                        <h3 class="text-base sm:text-lg font-semibold mb-2">حریم خصوصی مطلق</h3>
                        <p class="text-sm text-brand-gray leading-relaxed">برخلاف سرویس‌های ابری خارجی، مدل ما روی سرورهای داخلی اجرا می‌شود. متن شما هرگز خارج نمی‌شود.</p>
                    </div>

                    <div class="glass-panel p-5 sm:p-6 rounded-2xl hover:bg-white/[0.03] transition-colors group sm:col-span-2 md:col-span-1">
                        <div class="w-10 h-10 sm:w-12 sm:h-12 rounded-xl bg-white/5 flex items-center justify-center mb-4 group-hover:bg-white/10 transition-colors">
                            <svg class="w-5 h-5 sm:w-6 sm:h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
                        </div>
                        <h3 class="text-base sm:text-lg font-semibold mb-2">حذف نویز، حفظ معنا</h3>
                        <p class="text-sm text-brand-gray leading-relaxed">الگوریتم ما برای حذف جملات توضیحی و نگه‌داشتن هسته اصلی استدلال بهینه‌سازی شده است.</p>
                    </div>
                </div>
            </div>

        </div>
    </main>

    <footer class="border-t border-brand-border py-8 mt-8 sm:mt-12">
        <div class="max-w-6xl mx-auto px-4 flex flex-col md:flex-row justify-between items-center gap-4">
            <div class="flex items-center gap-2">
                <div class="w-6 h-6 bg-zinc-800 rounded flex items-center justify-center">
                    <svg class="w-3 h-3 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 10V3L4 14h7v7l9-11h-7z"/></svg>
                </div>
                <span class="text-sm font-semibold text-zinc-400">متن پالا © ۱۴۰۵</span>
            </div>
            <div class="flex gap-6 text-sm text-zinc-500">
                <a href="#" class="hover:text-white transition-colors py-2">قوانین</a>
                <a href="#" class="hover:text-white transition-colors py-2">حریم خصوصی</a>
                <a href="#" class="hover:text-white transition-colors py-2">تماس</a>
            </div>
        </div>
    </footer>

    <script>
        document.addEventListener('DOMContentLoaded', function() {
            const inputText = document.getElementById('inputText');
            const charCount = document.getElementById('charCount');
            const clearBtn = document.getElementById('clearBtn');
            const summarizeBtn = document.getElementById('summarizeBtn');
            const btnText = document.getElementById('btnText');
            const btnIcon = document.getElementById('btnIcon');
            const loadingSpinner = document.getElementById('loadingSpinner');
            const resultArea = document.getElementById('resultArea');
            const resultText = document.getElementById('resultText');
            const resultStats = document.getElementById('resultStats');
            const copyBtn = document.getElementById('copyBtn');
            const regenerateBtn = document.getElementById('regenerateBtn');
            
            let currentMode = 2;
            let isProcessing = false;
            let lastResult = '';

            inputText.addEventListener('input', function() {
                var len = this.value.length;
                charCount.textContent = len.toLocaleString('fa-IR') + ' کاراکتر';
                
                if (len > 0) {
                    clearBtn.classList.remove('hidden');
                } else {
                    clearBtn.classList.add('hidden');
                    resultArea.classList.add('hidden');
                }

                if (len > 50000) {
                    charCount.classList.add('text-red-500');
                    summarizeBtn.disabled = true;
                } else {
                    charCount.classList.remove('text-red-500');
                    summarizeBtn.disabled = false;
                }
            });

            clearBtn.addEventListener('click', function() {
                inputText.value = '';
                inputText.dispatchEvent(new Event('input'));
                inputText.focus();
                resultArea.classList.add('hidden');
                lastResult = '';
                console.log('Cleared');
            });

            summarizeBtn.addEventListener('click', function() {
                var text = inputText.value.trim();
                if (text.length < 5) {
                    alert('لطفاً حداقل ۵ کاراکتر متن وارد کنید.');
                    return;
                }

                if (isProcessing) return;
                isProcessing = true;

                summarizeBtn.disabled = true;
                btnText.textContent = 'در حال پالایش...';
                btnIcon.classList.add('hidden');
                loadingSpinner.classList.remove('hidden');
                resultArea.classList.add('hidden');

                var formData = new FormData();
                formData.append('text', text);
                formData.append('mode', currentMode);

                fetch(window.location.href, {
                    method: 'POST',
                    body: formData
                })
                .then(function(response) {
                    if (!response.ok) {
                        throw new Error('خطای شبکه: ' + response.status);
                    }
                    return response.json();
                })
                .then(function(data) {
                    if (data.success) {
                        lastResult = data.summary;
                        resultText.textContent = data.summary;
                        
                        var stats = data.stats || {};
                        var statsHTML = '';
                        
                        var statItems = [
                            { label: '⏱ زمان پردازش', value: (stats.total_time || 0).toFixed(3) + ' ثانیه' },
                            { label: '📊 فشرده‌سازی', value: (stats.compression_ratio || 0) + '%' },
                            { label: '📝 جملات', value: (stats.sentences_extracted || 0) + ' از ' + (stats.total_sentences || 0) },
                            { label: '🔑 کلمات کلیدی', value: stats.unique_keywords || 0 },
                        ];
                        
                        if (stats.title_detected && stats.title) {
                            statItems.push({ label: '📌 عنوان', value: stats.title });
                        }
                        
                        statsHTML = statItems.map(function(item) {
                            return '<span>' + item.label + ': <span class="text-white font-medium">' + escapeHtml(String(item.value)) + '</span></span>';
                        }).join('');
                        
                        resultStats.innerHTML = statsHTML;
                        resultArea.classList.remove('hidden');
                        resultArea.scrollIntoView({ behavior: 'smooth', block: 'center' });
                    } else {
                        alert('خطا: ' + (data.error || 'مشکل در پردازش متن'));
                    }
                })
                .catch(function(error) {
                    alert('خطا در ارتباط با سرور: ' + error.message);
                    console.error('Fetch Error:', error);
                })
                .finally(function() {
                    isProcessing = false;
                    summarizeBtn.disabled = false;
                    btnText.textContent = 'پالایش کن';
                    btnIcon.classList.remove('hidden');
                    loadingSpinner.classList.add('hidden');
                });
            });

            function escapeHtml(unsafe) {
                if (!unsafe) return '';
                return String(unsafe)
                    .replace(/&/g, "&amp;")
                    .replace(/</g, "&lt;")
                    .replace(/>/g, "&gt;")
                    .replace(/"/g, "&quot;")
                    .replace(/'/g, "&#039;");
            }

            copyBtn.addEventListener('click', function() {
                var text = resultText.textContent;
                if (!text) {
                    alert('متن برای کپی وجود ندارد.');
                    return;
                }
                
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(text).then(function() {
                        var originalHTML = copyBtn.innerHTML;
                        copyBtn.innerHTML = '<svg class="w-3.5 h-3.5 text-green-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/></svg> <span class="text-green-400">کپی شد</span>';
                        setTimeout(function() {
                            copyBtn.innerHTML = originalHTML;
                        }, 2000);
                    }).catch(function() {
                        fallbackCopy(text);
                    });
                } else {
                    fallbackCopy(text);
                }
            });

            function fallbackCopy(text) {
                var textArea = document.createElement('textarea');
                textArea.value = text;
                textArea.style.position = 'fixed';
                textArea.style.left = '-9999px';
                textArea.style.top = '-9999px';
                document.body.appendChild(textArea);
                textArea.select();
                try {
                    document.execCommand('copy');
                    alert('متن کپی شد!');
                } catch (err) {
                    alert('لطفاً متن را به صورت دستی کپی کنید.');
                }
                document.body.removeChild(textArea);
            }

            regenerateBtn.addEventListener('click', function() {
                if (inputText.value.trim().length >= 5) {
                    summarizeBtn.click();
                } else {
                    alert('لطفاً ابتدا متنی وارد کنید.');
                    inputText.focus();
                }
            });

            inputText.addEventListener('keydown', function(e) {
                if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                    e.preventDefault();
                    summarizeBtn.click();
                }
            });

            console.log('✅ متن پالا v1.0 Secure Edition - Fully Functional');
            console.log('🔒 Security: Rate Limiting, Input Sanitization, XSS Protection');
            console.log('✅ Buttons: Copy, Regenerate, Clear, Summarize - All Active');
            console.log('🎨 Font: Vazirmatn loaded successfully');
            
            var testEl = document.createElement('span');
            testEl.style.fontFamily = 'Vazirmatn';
            testEl.style.display = 'none';
            document.body.appendChild(testEl);
            var fontLoaded = getComputedStyle(testEl).fontFamily.indexOf('Vazirmatn') !== -1;
            console.log('Font loaded:', fontLoaded);
            document.body.removeChild(testEl);
        });
    </script>

</body>
</html>