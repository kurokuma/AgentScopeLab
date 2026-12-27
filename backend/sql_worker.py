import json
import sys

import duckdb

COLUMNS={"session_id":"VARCHAR","request_id":"VARCHAR","method":"VARCHAR","route":"VARCHAR","status":"SMALLINT",
         "duration_ms":"INTEGER","received_at":"TIMESTAMPTZ",
         "path_class":"VARCHAR","path_ref":"VARCHAR","query_ref":"VARCHAR","input_classes":"VARCHAR","agent_family":"VARCHAR",
         "uri":"VARCHAR","user_agent":"VARCHAR"}


def execute(data):
    engine = duckdb.connect(config={
        "enable_external_access":"false","allow_community_extensions":"false",
        "memory_limit":"128MB","threads":"1","max_temp_directory_size":"0MB",
    })
    engine.execute(f"CREATE TABLE traffic ({','.join(f'{name} {kind}' for name,kind in COLUMNS.items())})")
    # One JSON parameter: binding each value separately takes far longer than the API time limit.
    records=[dict(zip(COLUMNS,row)) for row in data["rows"]]
    engine.execute("INSERT INTO traffic SELECT unnest(from_json(?::JSON,?),recursive:=true)",
                   [json.dumps(records),json.dumps([COLUMNS])])
    statements = engine.extract_statements(data["query"])
    if len(statements)!=1 or statements[0].type!=duckdb.StatementType.SELECT:
        raise ValueError("Only a single SELECT can be executed")
    cursor=engine.execute(data["query"])
    result=cursor.fetchmany(1001)
    output={"columns":[column[0] for column in cursor.description],"rows":result[:1000],"truncated":len(result)>1000}
    encoded=json.dumps(output,default=str,ensure_ascii=False)
    if len(encoded.encode())>4*1024*1024:
        raise ValueError("Result exceeds size limit")
    return encoded


if __name__=="__main__":
    try:
        print(execute(json.load(sys.stdin)))
    except (duckdb.Error,ValueError,KeyError):
        sys.exit(1)
