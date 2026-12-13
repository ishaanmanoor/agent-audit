<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Http;

class PartnerStatusController extends Controller
{
    public function show()
    {
        return Http::get('https://status.partner.example/health')->json();
    }
}
