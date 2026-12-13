<?php

use App\Http\Controllers\AccountSummaryController;
use Illuminate\Support\Facades\Route;

Route::middleware(['auth', 'can:view,account'])
    ->get('/accounts/{account}/summary', [AccountSummaryController::class, 'show']);
