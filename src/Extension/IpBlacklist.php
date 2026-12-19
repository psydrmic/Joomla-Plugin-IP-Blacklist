<?php

/**
 * @package     Mbegin.Plugin
 * @subpackage  System.IpBlacklist
 * @license     GNU General Public License version 2 or later
 */

namespace Mbegin\Plugin\System\IpBlacklist\Extension;

\defined('_JEXEC') or die;

use Joomla\CMS\Plugin\CMSPlugin;
use Joomla\Event\SubscriberInterface;

/**
 * Collecte les IP des scanners (URL suspectes, User-Agent d'outils, rafales de 404)
 * dans un fichier .txt (une IP par ligne, sans doublon).
 */
final class IpBlacklist extends CMSPlugin implements SubscriberInterface
{
    public static function getSubscribedEvents(): array
    {
        return [
            'onAfterInitialise' => 'onAfterInitialise',
            'onAfterRespond'    => 'onAfterRespond',
        ];
    }

    /* ------------------------------------------------------------------ */
    /*  Événements                                                        */
    /* ------------------------------------------------------------------ */

    /** Blocage 403 optionnel des IP déjà listées. */
    public function onAfterInitialise(): void
    {
        if (!$this->params->get('block', 0) || !$this->getApplication()->isClient('site')) {
            return;
        }

        $ip = $this->clientIp();

        if ($ip === '' || $this->isIgnored($ip)) {
            return;
        }

        $file = $this->listFile();

        if (!is_file($file)) {
            return;
        }

        $banned = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];

        if (in_array($ip, array_map('trim', $banned), true)) {
            http_response_code(403);
            header('Connection: close');
            exit('Forbidden');
        }
    }

    /** Analyse de la requête une fois la réponse envoyée (aucun ralentissement pour le visiteur). */
    public function onAfterRespond(): void
    {
        if (!$this->getApplication()->isClient('site')) {
            return;
        }

        $ip = $this->clientIp();

        if ($ip === '' || $this->isIgnored($ip)) {
            return;
        }

        $rawUri = (string) ($_SERVER['REQUEST_URI'] ?? '');
        $uri    = strtolower(urldecode(urldecode($rawUri)));
        $ua     = strtolower((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''));

        // 1) Motifs d'URL suspects -> bannissement immédiat
        foreach ($this->lines((string) $this->params->get('patterns', ''), true) as $p) {
            if (strpos($uri, $p) !== false) {
                $this->ban($ip, 'url:' . $p, $rawUri);

                return;
            }
        }

        // 2) User-Agent d'outils de scan -> bannissement immédiat
        foreach ($this->lines((string) $this->params->get('uapatterns', ''), true) as $p) {
            if ($ua !== '' && strpos($ua, $p) !== false) {
                $this->ban($ip, 'ua:' . $p, $rawUri);

                return;
            }
        }

        // 3) Rafale de 404 -> bannissement
        if (http_response_code() === 404) {
            if ($this->params->get('ignorebots', 1) && preg_match('/googlebot|bingbot|duckduckbot|yandex|baiduspider|applebot|slurp/i', $ua)) {
                return;
            }

            $this->count404($ip, $rawUri);
        }
    }

    /* ------------------------------------------------------------------ */
    /*  Bannissement                                                      */
    /* ------------------------------------------------------------------ */

    private function count404(string $ip, string $uri): void
    {
        $max    = max(1, (int) $this->params->get('max404', 5));
        $window = max(10, (int) $this->params->get('window', 600));
        $now    = time();
        $cfile  = $this->logDir() . '/ipblacklist-404.json';

        $fp = @fopen($cfile, 'c+');

        if (!$fp) {
            return;
        }

        $reached = false;

        if (flock($fp, LOCK_EX)) {
            $data = json_decode((string) stream_get_contents($fp), true);
            $data = \is_array($data) ? $data : [];

            foreach ($data as $k => $times) {
                $times = array_values(array_filter((array) $times, static fn ($t) => $t > $now - $window));

                if ($times) {
                    $data[$k] = $times;
                } else {
                    unset($data[$k]);
                }
            }

            $data[$ip][] = $now;

            if (\count($data[$ip]) >= $max) {
                $reached = true;
                unset($data[$ip]);
            }

            ftruncate($fp, 0);
            rewind($fp);
            fwrite($fp, json_encode($data));
            fflush($fp);
            flock($fp, LOCK_UN);
        }

        fclose($fp);

        if ($reached) {
            $this->ban($ip, '404x' . $max, $uri);
        }
    }

    /** Ajoute l'IP au fichier .txt (sans doublon) et écrit une ligne de détail. */
    private function ban(string $ip, string $reason, string $uri): void
    {
        $file = $this->listFile();
        $new  = false;
        $fp   = @fopen($file, 'c+');

        if (!$fp) {
            return;
        }

        if (flock($fp, LOCK_EX)) {
            $existing = preg_split('/\R/', (string) stream_get_contents($fp), -1, PREG_SPLIT_NO_EMPTY) ?: [];

            if (!in_array($ip, array_map('trim', $existing), true)) {
                fseek($fp, 0, SEEK_END);
                fwrite($fp, $ip . "\n");
                fflush($fp);
                $new = true;
            }

            flock($fp, LOCK_UN);
        }

        fclose($fp);

        if ($new) {
            @chmod($file, 0664);
            $this->detailLog($ip, $reason, $uri);
        }
    }

    private function detailLog(string $ip, string $reason, string $uri): void
    {
        if (!$this->params->get('detaillog', 1)) {
            return;
        }

        $log = $this->logDir() . '/blacklist-ip-detail.log';

        // Rotation simple à 5 Mo
        if (is_file($log) && filesize($log) > 5 * 1024 * 1024) {
            @rename($log, $log . '.1');
        }

        $line = date('Y-m-d H:i:s') . "\t" . $ip . "\t" . $reason . "\t" . substr(preg_replace('/\s+/', ' ', $uri), 0, 300) . "\n";
        @file_put_contents($log, $line, FILE_APPEND | LOCK_EX);
    }

    /* ------------------------------------------------------------------ */
    /*  Utilitaires                                                       */
    /* ------------------------------------------------------------------ */

    private function logDir(): string
    {
        $dir = (string) $this->getApplication()->get('log_path');

        return rtrim($dir !== '' ? $dir : JPATH_ROOT . '/logs', '/\\');
    }

    private function listFile(): string
    {
        $f = trim((string) $this->params->get('file', ''));

        return $f !== '' ? $f : $this->logDir() . '/blacklist-ip.txt';
    }

    /** @return string[] */
    private function lines(string $text, bool $lower = false): array
    {
        $out = [];

        foreach (preg_split('/\R/', $text) ?: [] as $l) {
            $l = trim($l);

            if ($l !== '') {
                $out[] = $lower ? strtolower($l) : $l;
            }
        }

        return $out;
    }

    private function clientIp(): string
    {
        $ip     = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        $header = trim((string) $this->params->get('ipheader', ''));

        if ($header !== '') {
            $key = 'HTTP_' . strtoupper(str_replace('-', '_', $header));

            if (!empty($_SERVER[$key])) {
                $ip = trim(explode(',', (string) $_SERVER[$key])[0]);
            }
        }

        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '';
    }

    /** IP à ne jamais bannir : liste blanche (IP ou CIDR), réseaux privés/réservés, IP du serveur. */
    private function isIgnored(string $ip): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return true;
        }

        if ($ip === ($_SERVER['SERVER_ADDR'] ?? '')) {
            return true;
        }

        foreach ($this->lines((string) $this->params->get('whitelist', '')) as $rule) {
            if ($this->matches($ip, $rule)) {
                return true;
            }
        }

        return false;
    }

    private function matches(string $ip, string $rule): bool
    {
        if (strpos($rule, '/') === false) {
            return $ip === $rule;
        }

        [$subnet, $bits] = explode('/', $rule, 2);

        $ipBin  = @inet_pton($ip);
        $subBin = @inet_pton($subnet);

        if ($ipBin === false || $subBin === false || \strlen($ipBin) !== \strlen($subBin)) {
            return false;
        }

        $bits = (int) $bits;

        if ($bits < 0 || $bits > \strlen($ipBin) * 8) {
            return false;
        }

        $bytes = intdiv($bits, 8);
        $rem   = $bits % 8;

        if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($subBin, 0, $bytes)) {
            return false;
        }

        if ($rem > 0) {
            $mask = (0xFF << (8 - $rem)) & 0xFF;

            return (\ord($ipBin[$bytes]) & $mask) === (\ord($subBin[$bytes]) & $mask);
        }

        return true;
    }
}
