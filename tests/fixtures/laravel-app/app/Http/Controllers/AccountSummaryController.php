<?php

namespace App\Http\Controllers;

use App\Models\Account;

class AccountSummaryController extends Controller
{
    public function show(Account $account)
    {
        $this->authorize('view', $account);
        return response()->json(['name' => $account->name]);
    }
}
