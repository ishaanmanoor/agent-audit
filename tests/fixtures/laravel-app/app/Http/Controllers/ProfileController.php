<?php

namespace App\Http\Controllers;

use App\Models\Profile;
use Illuminate\Http\Request;

class ProfileController extends Controller
{
    public function update(Request $request, Profile $profile)
    {
        $this->authorize('update', $profile);
        $profile->fill($request->only(['display_name', 'time_zone']))->save();
        return response()->json($profile);
    }
}
