:- module(history,[save_report/4,history_list/2,history_get/3]).
:- encoding(utf8).
:- use_module(library(http/json)).
:- use_module(library(filesex)).
:- use_module(library(lists)).
:- use_module(library(date)).

% Un archivo por incidente. Cierre explícito de flujos y escritura serializada.
save_report(Dir,Case,Report,Id) :- with_mutex(nexus_history,save_locked(Dir,Case,Report,Id)).
save_locked(Dir,Case,Report,Id) :- make_directory_path(Dir),get_time(Now),Micros is round(Now*1000000),
    flag(nexus_seq,N,N+1),format(atom(Id),'~d-~d',[Micros,N]),file_path(Dir,Id,Path),
    atom_concat(Path,'.tmp',Tmp),stamp_date_time(Now,Date,'UTC'),format_time(atom(Created),'%Y-%m-%dT%H:%M:%SZ',Date),
    Record=_{id:Id,created:Created,name:Case.name,risk:Report.overall_risk,case:Case,report:Report},
    setup_call_cleanup(open(Tmp,write,S,[encoding(utf8)]),json_write_dict(S,Record),close(S)),rename_file(Tmp,Path).
file_path(Dir,Id,Path) :- atom_concat(Id,'.json',File),directory_file_path(Dir,File,Path).
valid_id(Id) :- atom(Id),atom_codes(Id,Codes),Codes\=[],maplist(id_char,Codes).
id_char(C) :- between(48,57,C),!.
id_char(45).
read_record(Path,R) :- setup_call_cleanup(open(Path,read,S,[encoding(utf8)]),json_read_dict(S,R,[value_string_as(atom)]),close(S)).
history_get(Dir,Id,R) :- valid_id(Id),file_path(Dir,Id,Path),exists_file(Path),read_record(Path,R).
summary(R,_{id:I,created:C,name:N,risk:K}) :- I=R.id,C=R.created,N=R.name,K=R.risk.
json_filename(F) :- file_name_extension(Id,json,F),valid_id(Id).
first_n(0,_,[]) :- !.
first_n(_,[],[]) :- !.
first_n(N,[X|Xs],[X|Ys]) :- M is N-1,first_n(M,Xs,Ys).
history_list(Dir,Out) :- (exists_directory(Dir)->directory_files(Dir,Files);Files=[]),include(json_filename,Files,Json),sort(Json,Sorted),reverse(Sorted,Latest),first_n(100,Latest,First),
    findall(S,(member(F,First),directory_file_path(Dir,F,P),catch(read_record(P,R),_,fail),summary(R,S)),Out).
