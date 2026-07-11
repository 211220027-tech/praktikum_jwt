    <?php
// --- KUNCI RAHASIA SERVER (JANGAN SAMPAI BOCOR) ---
$SECRET_KEY = 'Kunci_Super_Aman_Univ_Muh_PTK_2026';

// Fungsi 1: Base64Url Encode Khusus JWT
function base64url_encode($data) {
    $b64 = base64_encode($data);
    
    // Replace karakter '+', '/', dan hapus padding '='
    if ($b64 === false) return false;
    $url = strtr($b64, '+/', '-_');
    return rtrim($url, '=');
}

// Fungsi 2: Base64Url Decode Khusus JWT
function base64url_decode($data) {
    $b64 = strtr($data, '-_', '+/');
    
    // Kembalikan padding '=' yang hilang
    $b64_padded = str_pad($b64, strlen($b64) % 4, '=', STR_PAD_RIGHT);
    return base64_decode($b64_padded);
}

// Fungsi 3: Create JWT
function create_jwt($payload_data, $secret) {
    // 1. Header (Selalu sama: HS256)
    $header = json_encode(['typ' => 'JWT', 'alg' => 'HS256']);
    $base64UrlHeader = base64url_encode($header);

    // 2. Payload (Data Dinamis dari Parameter)
    $payload = json_encode($payload_data);
    $base64UrlPayload = base64url_encode($payload);

    // 3. Signature (HMAC SHA256)
    $signature = hash_hmac('sha256', $base64UrlHeader . "." . $base64UrlPayload, $secret, true);
    $base64UrlSignature = base64url_encode($signature);

    // Gabungkan ketiganya dengan titik
    return $base64UrlHeader . "." . $base64UrlPayload . "." . $base64UrlSignature;
}

// Fungsi 4: Verify JWT
function verify_jwt($jwt, $secret) {
    // Pecah token menjadi 3 bagian array
    $tokenParts = explode('.', $jwt);
    if (count($tokenParts) != 3) {
        return ['valid' => false, 'pesan' => 'Format Token Salah!'];
    }
    
    $header = $tokenParts[0];
    $payload = $tokenParts[1];
    $signature_provided = $tokenParts[2];

    // BUILD ULANG SIGNATURE di Server untuk pembuktian
    $signature_rebuilt = hash_hmac('sha256', $header . "." . $payload, $secret, true);
    $base64UrlSignature_rebuilt = base64url_encode($signature_rebuilt);

    // CEK TAMPERING (Peretasan/Pengubahan Payload)
    if (!hash_equals($base64UrlSignature_rebuilt, $signature_provided)) {
        return ['valid' => false, 'pesan' => 'Token Dimodifikasi / Palsu (Signature Invalid)!'];
    }

    // BACA ISI PAYLOAD UNTUK CEK KADALUWARSA (EXP)
    $payload_data = json_decode(base64url_decode($payload), true);
    $waktu_sekarang = time();
    
    if (isset($payload_data['exp']) && $waktu_sekarang > $payload_data['exp']) {
        return ['valid' => false, 'pesan' => 'Token Telah Kedaluwarsa (Expired)!'];
    }

    return ['valid' => true, 'pesan' => 'Token Sah!', 'data' => $payload_data];
}

// --- CONTROLLER FORM ---
$hasil_gen = ""; 
$hasil_ver = null;
$userid_input = "U001";
$role_input = "user";
$token_input = "";

if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $aksi = $_POST['aksi'] ?? '';

    if ($aksi == 'generate') {
        $userid_input = $_POST['userid'] ?? 'U001';
        $role_input = $_POST['role'] ?? 'user';
        
        $payload = [
            'iss' => 'web_universitas',
            'user_id' => $userid_input,
            'role' => $role_input,
            'exp' => time() + 3600 // Expired dalam 1 Jam (3600 detik)
        ];
        $hasil_gen = create_jwt($payload, $SECRET_KEY);
    } 
    else if ($aksi == 'verify') {
        $token_input = $_POST['token_jwt'] ?? '';
        $hasil_ver = verify_jwt($token_input, $SECRET_KEY);
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Simulasi API Token (JWT)</title>
    <!-- Import Tailwind CSS via CDN untuk desain yang sama -->
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="min-h-screen bg-gray-50 text-gray-900 p-8 font-sans flex justify-center">
    
    <div class="w-full max-w-4xl space-y-8">
        <!-- Header Section -->
        <div class="text-center space-y-2">
            <div class="inline-flex items-center justify-center p-3 bg-blue-100 rounded-full text-blue-600 mb-2">
                <svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="w-8 h-8"><path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="5.5"/></svg>
            </div>
            <h2 class="text-3xl font-bold tracking-tight text-gray-900">Simulasi API Token (JWT)</h2>
            <p class="text-gray-600 max-w-xl mx-auto">
                Praktikum Hack & Patch JWT: Base64Url, Header, Payload, dan Verifikasi HMAC Signature di Server PHP.
            </p>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-8">
            <!-- Box 1: Generate -->
            <div class="bg-white border border-gray-200 rounded-xl shadow-sm p-6 flex flex-col">
                <div class="flex items-center gap-2 mb-6 border-b pb-3">
                    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="w-5 h-5 text-blue-600"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10.4 12.6a2 2 0 0 1 3 0"/><path d="M10.4 17.4a2 2 0 0 0 3 0"/></svg>
                    <h3 class="text-xl font-semibold">1. Buat Token (Login)</h3>
                </div>
                
                <form method="POST" class="space-y-4">
                    <input type="hidden" name="aksi" value="generate">
                    <div>
                        <label class="block text-sm font-medium text-gray-700 mb-1">User ID:</label>
                        <input type="text" name="userid" value="<?= htmlspecialchars($userid_input) ?>" class="w-full px-4 py-2 border border-gray-300 rounded-md focus:ring-2 focus:ring-blue-500 focus:border-blue-500 outline-none transition-shadow">
                    </div>
                    <div>
                        <label class="block text-sm font-medium text-gray-700 mb-1">Role:</label>
                        <input type="text" name="role" value="<?= htmlspecialchars($role_input) ?>" class="w-full px-4 py-2 border border-gray-300 rounded-md focus:ring-2 focus:ring-blue-500 focus:border-blue-500 outline-none transition-shadow">
                    </div>
                    <button type="submit" class="w-full bg-blue-600 hover:bg-blue-700 text-white font-medium py-2.5 px-4 rounded-md transition-colors">
                        Generate JWT
                    </button>
                </form>
                
                <?php if ($hasil_gen): ?>
                <div class="mt-6 flex-grow flex flex-col">
                    <label class="block text-sm font-medium text-gray-700 mb-2">Hasil Token:</label>
                    <textarea rows="5" readonly class="w-full flex-grow px-4 py-3 bg-gray-50 border border-gray-300 rounded-md font-mono text-sm text-gray-800 break-all focus:outline-none"><?= htmlspecialchars($hasil_gen) ?></textarea>
                    <p class="mt-2 text-xs text-gray-500">
                        Copy token di atas dan uji (tamper) di jwt.io, lalu paste di form verifikasi.
                    </p>
                </div>
                <?php endif; ?>
            </div>

            <!-- Box 2: Verify -->
            <div class="bg-white border border-gray-200 rounded-xl shadow-sm p-6 flex flex-col">
                <div class="flex items-center gap-2 mb-6 border-b pb-3">
                    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="w-5 h-5 text-purple-600"><rect width="16" height="16" x="4" y="4" rx="2"/><rect width="6" height="6" x="9" y="9" rx="1"/><path d="M15 2v2"/><path d="M15 20v2"/><path d="M2 15h2"/><path d="M2 9h2"/><path d="M20 15h2"/><path d="M20 9h2"/><path d="M9 2v2"/><path d="M9 20v2"/></svg>
                    <h3 class="text-xl font-semibold">2. Verifikasi Endpoint API</h3>
                </div>
                
                <form method="POST" class="space-y-4">
                    <input type="hidden" name="aksi" value="verify">
                    <div>
                        <label class="block text-sm font-medium text-gray-700 mb-1">Masukkan JWT Anda:</label>
                        <textarea name="token_jwt" rows="5" required class="w-full px-4 py-3 border border-gray-300 rounded-md focus:ring-2 focus:ring-purple-500 focus:border-purple-500 font-mono text-sm outline-none transition-shadow resize-none" placeholder="Paste token JWT di sini..."><?= htmlspecialchars($token_input) ?></textarea>
                    </div>
                    <button type="submit" class="w-full bg-purple-600 hover:bg-purple-700 text-white font-medium py-2.5 px-4 rounded-md transition-colors">
                        Cek Validitas
                    </button>
                </form>

                <?php if ($hasil_ver): ?>
                <div class="mt-6 p-5 rounded-lg border-2 <?= $hasil_ver['valid'] ? 'bg-green-50 border-green-200' : 'bg-red-50 border-red-200' ?>">
                    <?php if ($hasil_ver['valid']): ?>
                        <div class="space-y-3">
                            <div class="flex items-center gap-2 text-green-700 font-bold">
                                <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="w-6 h-6"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>
                                <span class="text-lg"><?= htmlspecialchars($hasil_ver['pesan']) ?></span>
                            </div>
                            <div class="bg-white p-3 rounded-md border border-green-100">
                                <p class="text-xs font-semibold text-green-800 mb-1 uppercase tracking-wider">Payload Data:</p>
                                <pre class="text-xs overflow-x-auto text-green-900 font-mono"><?= htmlspecialchars(json_encode($hasil_ver['data'], JSON_PRETTY_PRINT)) ?></pre>
                            </div>
                        </div>
                    <?php else: ?>
                        <div class="flex items-center gap-2 text-red-700 font-bold">
                            <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="w-6 h-6 shrink-0"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>
                            <span class="text-lg"><?= htmlspecialchars($hasil_ver['pesan']) ?></span>
                        </div>
                    <?php endif; ?>
                </div>
                <?php endif; ?>
            </div>
        </div>
    </div>
</body>
</html>