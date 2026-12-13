<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;

class PartnerPreviewController extends Controller
{
    public function show(Request $request)
    {
        return Http::get($request->input('endpoint'))->json();
    }
}
