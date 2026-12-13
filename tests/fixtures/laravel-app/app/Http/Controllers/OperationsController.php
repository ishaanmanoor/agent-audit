<?php

namespace App\Http\Controllers;

use App\Models\Account;

class OperationsController extends Controller
{
    public function index(Account $account)
    {
        return response()->json($account->billingContacts()->get());
    }
}
