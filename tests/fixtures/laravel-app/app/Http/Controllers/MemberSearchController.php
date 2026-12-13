<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class MemberSearchController extends Controller
{
    public function index(Request $request)
    {
        $members = DB::select('select id, email from team_members where email = ?', [$request->input('email')]);
        return response()->json($members);
    }
}
