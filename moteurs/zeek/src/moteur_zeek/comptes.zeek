# Garde la réponse à « qui est ce compte ? » (SAMR), que Zeek lit sans l'écrire. Windows la demande
# à l'ouverture de session : elle porte le nom complet de la personne.
module Comptes;

export {
	redef enum Log::ID += { LOG };
	type Info: record {
		ts: time &log;
		uid: string &log;
		id: conn_id &log;
		reponse: string &log;
	};
}

event zeek_init()
	{
	Log::create_stream(Comptes::LOG, [$columns=Info, $path="comptes"]);
	}

event dce_rpc_response_stub(c: connection, fid: count, ctx_id: count, opnum: count, stub: string)
	{
	# SamrQueryInformationUser et sa seconde version. Python écarte ce qui n'a pas la bonne forme.
	if ( ( opnum == 36 || opnum == 47 ) && |stub| < 16384 )
		Log::write(Comptes::LOG, [$ts=network_time(), $uid=c$uid, $id=c$id,
		                          $reponse=bytestring_to_hexstr(stub)]);
	}
