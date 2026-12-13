<?php

namespace App\Http\Controllers;

use App\Models\Account;

class AccountBillingController extends Controller
{
    public function show(Account $account)
    {
        return response()->json($account->invoices()->latest()->get());
    }
}
