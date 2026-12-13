<?php

use App\Http\Controllers\AccountBillingController;
use App\Http\Controllers\OperationsController;
use Illuminate\Support\Facades\Route;

Route::middleware('auth')->group(function () {
    Route::get('/accounts/{account}/billing', [AccountBillingController::class, 'show']);
});

Route::middleware(['auth', 'can:view,account'])->group(function () {
    Route::get('/operations/{account}', [OperationsController::class, 'index'])
        ->withoutMiddleware(['auth', 'can:view,account']);
});

require __DIR__ . '/portal.php';
