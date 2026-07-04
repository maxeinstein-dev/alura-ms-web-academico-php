<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Carbon;

class DefinirSenhaController extends Controller
{
    public function definir(Request $request): Response
    {
        $token = $request->json('token');
        $senha = $request->json('senha');

        if (!$token || !$senha) {
            return response('Token e senha são obrigatórios', 422);
        }

        $user = User::where('password_reset_token', hash('sha256', $token))->first();
        if (!$user) {
            return response('Token inválido', 404);
        }

        if (Carbon::parse($user->password_reset_expires_at)->isPast()) {
            return response('Token expirado', 410);
        }

        $user->password = password_hash($senha, PASSWORD_ARGON2ID);
        $user->password_reset_token = null;
        $user->password_reset_expires_at = null;
        $user->save();

        return response('Senha definida com sucesso', 200);
    }
}
