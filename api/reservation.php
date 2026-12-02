<?php
/**
 * La Criée – API de réservation (PHP 8+, sans base de données)
 *
 * GET  /api/reservation.php  -> renvoie jeton CSRF (session), créneaux et règles métier
 * POST /api/reservation.php  -> valide les données JSON puis les écrit dans data/reservations.json
 *
 * Sécurité : session + jeton CSRF, champ piège anti-robot, limitation de fréquence,
 * validation stricte côté serveur, prix recalculés depuis menu.json, écriture verrouillée.
 */
declare(strict_types=1);

date_default_timezone_set('Europe/Paris');

// ---------- Configuration ----------
const FICHIER_RESA = __DIR__ . '/../data/reservations.json';
const FICHIER_MENU = __DIR__ . '/../data/menu.json';
const CRENEAUX = ['12:00', '12:30', '13:00', '13:30', '19:00', '19:30', '20:00', '20:30', '21:00', '21:30'];
const JOURS_FERMES = [1];              // 0 = dimanche, 1 = lundi, ...
const MAX_PERSONNES = 12;
const MAX_COUVERTS_PAR_CRENEAU = 30;   // capacité de la salle
const JOURS_MAX_A_L_AVANCE = 120;
const DELAI_ENTRE_ENVOIS = 5;          // secondes

// ---------- Session et en-têtes ----------
session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax']);
session_start();

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

/** Envoie une réponse JSON et termine le script. */
function repondre(int $code, array $corps): never
{
    http_response_code($code);
    echo json_encode($corps, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

/** Génère (ou renouvelle) le jeton CSRF stocké en session. */
function nouveauJeton(): string
{
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}

/** Nettoie une chaîne : trim + suppression des caractères de contrôle. */
function nettoyer(mixed $v, bool $multiligne = false): string
{
    $v = is_string($v) ? trim($v) : '';
    $motif = $multiligne ? '/[\x00-\x09\x0B-\x1F\x7F]/u' : '/[\x00-\x1F\x7F]/u';
    return (string) preg_replace($motif, '', $v);
}

// ---------- GET : configuration pour le formulaire ----------
if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    repondre(200, [
        'token'        => $_SESSION['csrf'] ?? nouveauJeton(),
        'creneaux'     => CRENEAUX,
        'joursFermes'  => JOURS_FERMES,
        'maxPersonnes' => MAX_PERSONNES,
    ]);
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    repondre(405, ['ok' => false, 'message' => 'Méthode non autorisée.']);
}

// ---------- POST : lecture du corps JSON ----------
$brut = file_get_contents('php://input');
$d = json_decode($brut ?: '', true);
if (!is_array($d) || strlen($brut) > 20000) {
    repondre(400, ['ok' => false, 'message' => 'Requête invalide.']);
}

// Contrôle CSRF
$jetonSession = (string) ($_SESSION['csrf'] ?? '');
if ($jetonSession === '' || !hash_equals($jetonSession, (string) ($d['csrf'] ?? ''))) {
    repondre(403, ['ok' => false, 'message' => 'Session expirée. Rechargez la page.', 'token' => nouveauJeton()]);
}

// Anti-robot : le champ « website » doit rester vide (on feint le succès)
if (nettoyer($d['website'] ?? '') !== '') {
    repondre(200, ['ok' => true, 'message' => 'Réservation enregistrée.', 'token' => nouveauJeton()]);
}

// Limitation de fréquence (une réservation toutes les 5 s par session)
$maintenant = time();
if ($maintenant - (int) ($_SESSION['dernier_envoi'] ?? 0) < DELAI_ENTRE_ENVOIS) {
    repondre(429, ['ok' => false, 'message' => 'Trop de tentatives. Patientez quelques secondes.', 'token' => $jetonSession]);
}

// ---------- Validation ----------
$erreurs = [];

$nom = nettoyer($d['nom'] ?? '');
if (mb_strlen($nom) < 2 || mb_strlen($nom) > 80) {
    $erreurs['nom'] = 'Indiquez votre nom (2 à 80 caractères).';
}

$email = nettoyer($d['email'] ?? '');
if (mb_strlen($email) > 120 || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
    $erreurs['email'] = 'Adresse e-mail invalide.';
}

$telephone = nettoyer($d['telephone'] ?? '');
if ($telephone !== '' && !preg_match('/^\+?[0-9 .\-]{8,18}$/', $telephone)) {
    $erreurs['telephone'] = 'Numéro invalide.';
}

$couverts = $d['couverts'] ?? null;
if (!is_int($couverts) || $couverts < 1 || $couverts > MAX_PERSONNES) {
    $erreurs['couverts'] = 'Entre 1 et ' . MAX_PERSONNES . ' personnes.';
}

$message = nettoyer($d['message'] ?? '', true);
if (mb_strlen($message) > 300) {
    $erreurs['message'] = '300 caractères maximum.';
}

// Date : format strict, pas dans le passé, pas trop loin, pas un jour de fermeture
$dateTxt = nettoyer($d['date'] ?? '');
$date = DateTimeImmutable::createFromFormat('!Y-m-d', $dateTxt);
$aujourdhui = new DateTimeImmutable('today');
if (!$date || $date->format('Y-m-d') !== $dateTxt) {
    $erreurs['date'] = 'Date invalide.';
} elseif ($date < $aujourdhui) {
    $erreurs['date'] = 'Cette date est déjà passée.';
} elseif ($date > $aujourdhui->modify('+' . JOURS_MAX_A_L_AVANCE . ' days')) {
    $erreurs['date'] = 'Réservation possible jusqu’à ' . JOURS_MAX_A_L_AVANCE . ' jours à l’avance.';
} elseif (in_array((int) $date->format('w'), JOURS_FERMES, true)) {
    $erreurs['date'] = 'Le restaurant est fermé ce jour-là.';
}

// Heure : doit faire partie de la liste blanche, et ne pas être déjà passée aujourd'hui
$heure = nettoyer($d['heure'] ?? '');
if (!in_array($heure, CRENEAUX, true)) {
    $erreurs['heure'] = 'Horaire invalide.';
} elseif (!isset($erreurs['date']) && $dateTxt === $aujourdhui->format('Y-m-d') && $heure <= date('H:i')) {
    $erreurs['heure'] = 'Cet horaire est déjà passé.';
}

// Précommande : on ne retient que id + quantité, les prix viennent du serveur
$precommande = [];
$totalPrecommande = 0.0;
$lignesRecues = $d['precommande'] ?? [];
if (!is_array($lignesRecues) || count($lignesRecues) > 30) {
    $erreurs['precommande'] = 'Panier invalide.';
} elseif ($lignesRecues) {
    $menu = json_decode((string) @file_get_contents(FICHIER_MENU), true);
    $catalogue = [];
    foreach (($menu['items'] ?? []) as $item) {
        $catalogue[$item['id']] = $item;
    }
    foreach ($lignesRecues as $ligne) {
        $id = is_array($ligne) ? (string) ($ligne['id'] ?? '') : '';
        $qte = is_array($ligne) ? ($ligne['qty'] ?? null) : null;
        if (!isset($catalogue[$id]) || !is_int($qte) || $qte < 1 || $qte > 20) {
            $erreurs['precommande'] = 'Le panier contient un article invalide.';
            break;
        }
        $prix = (float) $catalogue[$id]['price'];
        $precommande[] = ['id' => $id, 'nom' => $catalogue[$id]['name'], 'qte' => $qte, 'prix_unitaire' => $prix];
        $totalPrecommande += $prix * $qte;
    }
}

if ($erreurs) {
    repondre(422, ['ok' => false, 'message' => 'Certains champs sont à corriger.', 'erreurs' => $erreurs, 'token' => $jetonSession]);
}

// ---------- Écriture dans le fichier JSON (verrou exclusif) ----------
$fp = fopen(FICHIER_RESA, 'c+');
if ($fp === false || !flock($fp, LOCK_EX)) {
    repondre(500, ['ok' => false, 'message' => 'Stockage indisponible. Vérifiez les droits du dossier data/.']);
}

$contenu = stream_get_contents($fp);
$liste = $contenu === '' || $contenu === false ? [] : json_decode($contenu, true);
if (!is_array($liste)) {
    $liste = [];
}

// Capacité : somme des couverts déjà réservés sur ce créneau
$deja = 0;
foreach ($liste as $r) {
    if (($r['date'] ?? '') === $dateTxt && ($r['heure'] ?? '') === $heure) {
        $deja += (int) ($r['couverts'] ?? 0);
    }
}
if ($deja + $couverts > MAX_COUVERTS_PAR_CRENEAU) {
    flock($fp, LOCK_UN);
    fclose($fp);
    repondre(409, ['ok' => false, 'message' => 'Ce créneau est complet. Essayez un autre horaire.',
                   'erreurs' => ['heure' => 'Complet à cette heure.'], 'token' => $jetonSession]);
}

$reference = 'R-' . date('Ymd') . '-' . strtoupper(bin2hex(random_bytes(3)));
$liste[] = [
    'reference'   => $reference,
    'cree_le'     => date('c'),
    'nom'         => $nom,
    'email'       => $email,
    'telephone'   => $telephone,
    'date'        => $dateTxt,
    'heure'       => $heure,
    'couverts'    => $couverts,
    'message'     => $message,
    'precommande' => $precommande,
    'total'       => round($totalPrecommande, 2),
];

ftruncate($fp, 0);
rewind($fp);
fwrite($fp, json_encode($liste, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
fflush($fp);
flock($fp, LOCK_UN);
fclose($fp);

$_SESSION['dernier_envoi'] = $maintenant;

repondre(201, [
    'ok'        => true,
    'reference' => $reference,
    'message'   => "Table confirmée pour $couverts personne(s) le " . $date->format('d/m/Y') . " à " . str_replace(':', 'h', $heure)
                   . ". Référence : $reference.",
    'token'     => nouveauJeton(),
]);
